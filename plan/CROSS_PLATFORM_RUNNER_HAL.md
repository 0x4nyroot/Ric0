# ⚡ Rric00 (Rico) — Çapraz Platform Ephemeral C Runner Donanım/İşletim Sistemi Soyutlama Katmanı (Cross-Platform Runner HAL Specification)

> **Platform:** Evidence-Driven Security Validation Platform  
> **Hedef Sistemler:** Linux (musl-static / glibc-static x86_64 & aarch64) ve Microsoft Windows (Win32 / x64 C Runtime `/MT`)  
> **Temel Standartlar:** ANSI C11, Sıfır Harici Bağımlılık (Zero External Dependencies), Sıfır Kalıntı (Zero-Residue), Çekirdek Seviyesinde Süreç İzolasyonu (Kernel-Enforced Confinement)  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (Fail-Closed, Sıfır Kalıntı, Rootkit/Zararlı Yazılım Taktiklerinin Kesin Yasağı)

---

## 1. Mimari Gereksinim ve Platform Ayrımı

Kurumsal güvenlik doğrulama testlerinin icra edildiği altyapılarda Linux sunucular kadar Microsoft Windows işletim sistemli Active Directory etki alanı denetleyicileri (Domain Controller), yönetim sunucuları ve son kullanıcı iş istasyonları kritik bir yer tutar.

Şu anki `runner/` kod tabanı, tamamen POSIX/Linux sistem çağrılarına (`fork()`, `execve()`, `memfd_create()`, `pipe()`, `prctl()`, `waitpid()`, `sigaction()`, `sys/socket.h`) sıkı sıkıya bağlıdır. 

Windows ortamında güvenli ve kalıntısız bir doğrulama gerçekleştirmek için:
1. `fork()` veya `memfd_create()` sistem çağrıları Windows çekirdeğinde (NTOSKRNL) bulunmaz.
2. Windows üzerinde kötü amaçlı yazılım taktikleri (Process Hollowing, reflective DLL loading, APC injection vb.) **[`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) 1.2 maddesi uyarınca kesinlikle yasaktır.**
3. Test süreçlerinin arka planda yetim (orphan) kalmasını engellemek için Windows çekirdeğinin sağladığı **Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)** mekanizması kullanılmalıdır.
4. Ağ ve bellek sıfırlama çağrıları Winsock2 ve `SecureZeroMemory` ile soyutlanmalıdır.

---

## 2. HAL (Hardware/OS Abstraction Layer) Mimarisi ve Dizin Hiyerarşisi

Kod tabanındaki işletim sistemi bağımlılıkları `include/hal/` altında soyut arayüzlerle (interface) toplanır:

```
runner/
├── include/
│   ├── hal/
│   │   ├── rico_hal.h             # Ana HAL başlık dosyası
│   │   ├── rico_hal_process.h     # Süreç başlatma, izleme, kill ve job object sınırlaması
│   │   ├── rico_hal_net.h         # Soket oluşturma, non-blocking I/O, connect, close
│   │   ├── rico_hal_memory.h      # Arena, güvenli bellek sıfırlama (SecureZeroMemory / explicit_bzero)
│   │   ├── rico_hal_time.h        # Monotonik saat, nanosaniye zaman ve watchdog
│   │   └── rico_hal_interface.h   # Yerel ağ arayüzleri ve IP keşfi (getifaddrs / GetAdaptersAddresses)
│   ├── crypto/                    # Monocypher (Saf C, %100 taşınabilir)
│   └── protocol.h                 # Wire Protocol v3
└── src/
    ├── hal/
    │   ├── linux/
    │   │   ├── hal_linux_process.c
    │   │   ├── hal_linux_net.c
    │   │   ├── hal_linux_memory.c
    │   │   └── hal_linux_interface.c
    │   └── windows/
    │       ├── hal_windows_process.c
    │       ├── hal_windows_net.c
    │       ├── hal_windows_memory.c
    │       └── hal_windows_interface.c
    ├── arena.c
    ├── session.c
    └── main.c
```

---

## 3. Windows Süreç İzolasyonu ve Win32 Job Objects (Zero Orphan Process Guarantee)

Windows üzerinde alt süreçlerin (child processes) test sonlandığında veya Runner çöktüğünde sistemde askıda kalmasını önlemek için Win32 **Job Objects** çekirdek nesnesi zorunlu tutulur:

```mermaid
flowchart TD
    subgraph WindowsKernel ["Windows NT Çekirdeği (Kernel Object Manager)"]
        JobObject["Win32 Job Object<br/>Limit: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE"]
        Child1["Alt Süreç: powershell.exe"]
        Child2["Torun Süreç: whoami.exe"]
        
        JobObject --- Child1
        JobObject --- Child2
    end

    RunnerWin["Rric00 Runner (Windows HAL)"] -->|"CreateJobObjectA()"| JobObject
    RunnerWin -->|"CreateProcessA(CREATE_SUSPENDED)"| Child1
    RunnerWin -->|"AssignProcessToJobObject()"| JobObject
    RunnerWin -->|"ResumeThread()"| Child1

    Crash["💥 Runner Çöküşü / SIGKILL / CloseHandle"] -.->|"Kernel Tetikleyici"| JobObject
    JobObject ==>|"Kernel Zorlamalı Anında İmha"| Child1
    JobObject ==>|"Tüm Ağaç İmha Edilir"| Child2
```

### Windows Süreç HAL Uygulaması (`src/hal/windows/hal_windows_process.c`)

```c
#if defined(_WIN32)
#include "hal/rico_hal_process.h"
#include <windows.h>
#include <stdio.h>

int rico_hal_spawn_sandboxed_process(
    const char *command_line,
    const char *stdin_input,
    size_t stdin_len,
    uint32_t timeout_ms,
    rico_process_output_t *out_result)
{
    if (!command_line || !out_result) return -1;
    memset(out_result, 0, sizeof(rico_process_output_t));

    // 1. Anonim Borular (Anonymous Pipes) Oluştur (Stdout/Stderr ve Stdin)
    HANDLE h_stdout_read = NULL, h_stdout_write = NULL;
    HANDLE h_stdin_read = NULL, h_stdin_write = NULL;

    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(SECURITY_ATTRIBUTES);
    sa.bInheritHandle = TRUE;
    sa.lpSecurityDescriptor = NULL;

    if (!CreatePipe(&h_stdout_read, &h_stdout_write, &sa, 0)) return -1;
    if (!SetHandleInformation(h_stdout_read, HANDLE_FLAG_INHERIT, 0)) goto cleanup_pipes;

    if (stdin_input && stdin_len > 0) {
        if (!CreatePipe(&h_stdin_read, &h_stdin_write, &sa, 0)) goto cleanup_pipes;
        if (!SetHandleInformation(h_stdin_write, HANDLE_FLAG_INHERIT, 0)) goto cleanup_pipes;
    }

    // 2. Win32 Job Object Oluştur ve Otomatik İmha Bayrağını Kur
    HANDLE h_job = CreateJobObjectA(NULL, NULL);
    if (!h_job) goto cleanup_pipes;

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli = {0};
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if (!SetInformationJobObject(h_job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
        CloseHandle(h_job);
        goto cleanup_pipes;
    }

    // 3. Süreci CREATE_SUSPENDED ile Başlat
    STARTUPINFOA si = {0};
    PROCESS_INFORMATION pi = {0};
    si.cb = sizeof(STARTUPINFOA);
    si.hStdOutput = h_stdout_write;
    si.hStdError = h_stdout_write;
    si.hStdInput = (stdin_input && stdin_len > 0) ? h_stdin_read : GetStdHandle(STD_INPUT_HANDLE);
    si.dwFlags |= STARTF_USESTDHANDLES;

    char cmd_copy[4096];
    strncpy(cmd_copy, command_line, sizeof(cmd_copy) - 1);

    BOOL created = CreateProcessA(
        NULL, cmd_copy, NULL, NULL, TRUE,
        CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi
    );

    // Yazma uçlarını ebeveynde kapat (EOF oluşabilmesi için)
    CloseHandle(h_stdout_write);
    h_stdout_write = NULL;
    if (h_stdin_read) { CloseHandle(h_stdin_read); h_stdin_read = NULL; }

    if (!created) {
        CloseHandle(h_job);
        goto cleanup_pipes;
    }

    // 4. Süreci Job Object'e Ata ve Çalışmayı Başlat
    AssignProcessToJobObject(h_job, pi.hProcess);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    // 5. Stdin Verisini Besle (Disk İzi Bırakmadan In-Memory Betik Yürütme)
    if (stdin_input && stdin_len > 0 && h_stdin_write) {
        DWORD bytes_written = 0;
        WriteFile(h_stdin_write, stdin_input, (DWORD)stdin_len, &bytes_written, NULL);
        CloseHandle(h_stdin_write);
        h_stdin_write = NULL;
    }

    // 6. Çıktıyı Oku ve Zaman Aşımını İzle (Deadlock Önleme: Boru Tamponunu Eşzamanlı Boşalt)
    DWORD total_read = 0;
    DWORD start_tick = GetTickCount();
    bool process_completed = false;

    while (1) {
        // Boruda okunabilir veri var mı denetle (Child'ın WriteFile'da askıda kalmasını önler)
        DWORD bytes_avail = 0;
        if (PeekNamedPipe(h_stdout_read, NULL, 0, NULL, &bytes_avail, NULL) && bytes_avail > 0) {
            DWORD to_read = bytes_avail;
            if (total_read + to_read > sizeof(out_result->stdout_buf) - 1) {
                to_read = (DWORD)(sizeof(out_result->stdout_buf) - 1 - total_read);
            }
            if (to_read > 0) {
                DWORD bytes_read = 0;
                if (ReadFile(h_stdout_read, out_result->stdout_buf + total_read, to_read, &bytes_read, NULL) && bytes_read > 0) {
                    total_read += bytes_read;
                }
            }
        }

        // Sürecin tamamlanıp tamamlanmadığını denetle (50ms dilimler)
        DWORD wait_res = WaitForSingleObject(pi.hProcess, 50);
        if (wait_res == WAIT_OBJECT_0) {
            process_completed = true;
            break;
        }

        // Zaman aşımı kontrolü
        if (GetTickCount() - start_tick >= timeout_ms) {
            out_result->timed_out = true;
            TerminateJobObject(h_job, 142); // Job içindeki tüm ağacı sonlandır
            break;
        }
    }

    // Süreç bittikten sonra boruda kalan son baytları boşalt
    if (process_completed) {
        DWORD exit_code = 0;
        GetExitCodeProcess(pi.hProcess, &exit_code);
        out_result->exit_code = (int)exit_code;

        DWORD bytes_read = 0;
        while (total_read < sizeof(out_result->stdout_buf) - 1) {
            DWORD to_read = (DWORD)(sizeof(out_result->stdout_buf) - 1 - total_read);
            if (!ReadFile(h_stdout_read, out_result->stdout_buf + total_read, to_read, &bytes_read, NULL) || bytes_read == 0) {
                break; // EOF
            }
            total_read += bytes_read;
        }
    }

    out_result->stdout_len = total_read;
    out_result->stdout_buf[total_read] = '\0';

    CloseHandle(pi.hProcess);
    CloseHandle(h_job); // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE kalan süreçleri temizler
    CloseHandle(h_stdout_read);
    return 0;

cleanup_pipes:
    if (h_stdout_read) CloseHandle(h_stdout_read);
    if (h_stdout_write) CloseHandle(h_stdout_write);
    if (h_stdin_read) CloseHandle(h_stdin_read);
    if (h_stdin_write) CloseHandle(h_stdin_write);
    return -1;
}
#endif
```

---

## 4. Bellek Temizliği ve Zero-Residue Garantisi (Linux vs Windows)

Derleyicilerin kullanılmayan bellek sıfırlama çağrılarını "ölü kod eliminasyonu (Dead Store Elimination)" ile optimize edip kaldırmasını engellemek için işletim sistemine özel garantili fonksiyonlar kullanılır:

### Bellek Sıfırlama HAL Arayüzü (`include/hal/rico_hal_memory.h`)

```c
#ifndef RICO_HAL_MEMORY_H
#define RICO_HAL_MEMORY_H

#include <stddef.h>

#if defined(_WIN32)
#include <windows.h>
static inline void rico_hal_secure_zero(void *ptr, size_t len) {
    if (ptr && len > 0) {
        SecureZeroMemory(ptr, len); // Win32 API garantili (optimizasyonla kaldırılamaz)
    }
}
#elif defined(__linux__)
#include <string.h>
static inline void rico_hal_secure_zero(void *ptr, size_t len) {
    if (ptr && len > 0) {
#if defined(__GLIBC__) && !defined(__UCLIBC__)
        explicit_bzero(ptr, len);
#else
        // musl-libc veya C11 memset_s uyumu
        volatile unsigned char *p = (volatile unsigned char *)ptr;
        while (len--) *p++ = 0;
#endif
    }
}
#endif

#endif // RICO_HAL_MEMORY_H
```

---

## 5. Ağ ve Soket Soyutlama Katmanı (Winsock2 vs POSIX)

Windows üzerinde Winsock2 kütüphanesi kullanılmadan önce `WSAStartup` başlatılması ve süreç sonunda `WSACleanup` çağrılması zorunludur:

```c
// include/hal/rico_hal_net.h
#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET rico_socket_t;
#define RICO_INVALID_SOCKET INVALID_SOCKET
#define RICO_SOCKET_ERROR   SOCKET_ERROR
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
typedef int rico_socket_t;
#define RICO_INVALID_SOCKET (-1)
#define RICO_SOCKET_ERROR   (-1)
#endif

int  rico_hal_net_init(void);
void rico_hal_net_cleanup(void);
rico_socket_t rico_hal_socket_connect(const char *ip, uint16_t port, uint32_t timeout_ms);
int  rico_hal_socket_close(rico_socket_t s);
```

### Windows HAL Ağ Başlatma ve Sonlandırma
```c
int rico_hal_net_init(void) {
#if defined(_WIN32)
    WSADATA wsa_data;
    int res = WSAStartup(MAKEWORD(2, 2), &wsa_data);
    return (res == 0) ? 0 : -1;
#else
    return 0; // POSIX için ön başlatma gerekmez
#endif
}

void rico_hal_net_cleanup(void) {
#if defined(_WIN32)
    WSACleanup();
#endif
}
```

---

## 6. Sinyal ve Acil Durum Yakalama (Console Control Handlers)

Linux'ta `SIGINT`, `SIGTERM`, `SIGALRM` sinyalleri kullanılırken, Windows konsol ve hizmet ortamında `SetConsoleCtrlHandler` kullanılır:

```c
#if defined(_WIN32)
static BOOL WINAPI WindowsConsoleHandler(DWORD ctrl_type) {
    switch (ctrl_type) {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
        case CTRL_CLOSE_EVENT:
        case CTRL_LOGOFF_EVENT:
        case CTRL_SHUTDOWN_EVENT:
            // Acil durum temizlik ve bellek sıfırlama
            runner_abort_emergency();
            return TRUE;
        default:
            return FALSE;
    }
}

void rico_hal_setup_emergency_handlers(void) {
    SetConsoleCtrlHandler(WindowsConsoleHandler, TRUE);
}
#else
void rico_hal_setup_emergency_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = linux_signal_handler;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}
#endif
```

---

## 7. Derleme Matrisi ve Dağıtım Hedefleri

| Hedef Platform | Derleyici | Bayraklar / Ayarlar | Statik Bağımlılık Durumu | Sonuç Çıktı Boyutu |
| :--- | :--- | :--- | :--- | :--- |
| **Linux x86_64** | `musl-gcc` | `-static -O2 -Wall -Werror` | **%100 Bağımsız Statik ELF** (Sıfır glibc bağımlılığı) | ~180 KB (stripped) |
| **Linux aarch64** | `aarch64-linux-musl-gcc`| `-static -O2 -Wall -Werror` | **%100 Bağımsız Statik ELF** | ~190 KB (stripped) |
| **Windows x64** | `MSVC (cl.exe)` | `/MT /O2 /W4 /WX` | **%100 Statik C Runtime (`/MT`)** (Sadece `kernel32`, `ws2_32`, `iphlpapi`) | ~140 KB |
| **Windows x64 (MinGW)** | `x86_64-w64-mingw32-gcc` | `-static -static-libgcc -O2` | **%100 Bağımsız Taşınabilir PE EXE** | ~160 KB (stripped) |
