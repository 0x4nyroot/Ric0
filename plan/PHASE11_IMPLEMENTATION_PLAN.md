# ⚡ Rric00 (Rico) — Faz 11: Çapraz Platform Ephemeral C Runner HAL (Linux musl & Windows Win32) ve Win32 Job Object İzolasyonu

## Bütünleşik Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (18 Atomik Commit / 9 Blok / %50 - %50)

> **Tarih:** 2026-10-24  
> **Branch:** `feature/phase11-cross-platform-runner-hal`  
> **Aşama:** Faz 11 — Çapraz Platform Ephemeral C Runner Donanım/İşletim Sistemi Soyutlama Katmanı (HAL), Linux musl-static ve Windows Win32 Çift Yönlü İzolasyonu, Win32 Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) ile Kesin Sıfır Yetim Süreç Garantisi, Çift Kanallı Anonim Boru (Anonymous Pipe) Tampon Tıkanması (Deadlock) Savunması (`PeekNamedPipe` / Non-blocking `poll`), Garantili Bellek Sıfırlama (`SecureZeroMemory` vs `explicit_bzero`), Winsock2 ve POSIX Ağ Soyutlaması, Çapraz Derleme Pipeline'ı (`musl-gcc` & `x86_64-w64-mingw32-gcc`).  
> **Geliştirici Ekip:**  
> - **Geliştirici 1 (0x4nyroot):** 1. ile 9. commit arası (Plan Dokümanı, HAL Çekirdek Başlık Tanımları, Linux HAL Süreç/Bellek/Zaman/Ağ İmplementasyonu, Windows HAL Bellek (`SecureZeroMemory`), Monotonik Zaman ve Winsock2 Ağ Modülleri, C Runner Çekirdeğinin HAL Arayüzlerine Refaktör Edilmesi, Linux HAL ASan/UBSan Unit Testleri).  
> - **Geliştirici 2 (Mehmet8-Dev):** 10. ile 18. commit arası (Windows Win32 Job Object İzolasyonu, `CREATE_SUSPENDED` ve Job Atama Motoru, Windows Anonymous Pipe Non-blocking Eşzamanlı Tüketim Döngüsü (`PeekNamedPipe`), Windows Ağ Arayüzleri Keşfi (`GetAdaptersAddresses`), `SetConsoleCtrlHandler` Konsol Olay Yakalayıcısı, Runner `main.c` HAL Başlatma/Temizlik Entegrasyonu, `Makefile` musl-static & MinGW Çapraz Derleme Hedefleri, Windows/MinGW Mock Doğrulama Testleri, Faz 11 Kabul Duman Testi).  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/ghost/Masaüstü/Rric00/GEMINI.md) (PostgreSQL Port 5099 Kesin Kuralı, Sıfır Kalıntı / Zero-Residue, Fail-Closed Kapsam, Mühendislik Dürüstlüğü, Rootkit/Kalıcılık Yasağı, Matematiksel Kesinlik)  
> **Referans Şartname:** [`plan/CROSS_PLATFORM_RUNNER_HAL.md`](file:///home/ghost/Masaüstü/Rric00/plan/CROSS_PLATFORM_RUNNER_HAL.md) ve [`plan/SCOPE.md`](file:///home/ghost/Masaüstü/Rric00/plan/SCOPE.md)

---

## 1. Faz 11 Kapsamının Gerekçesi ve Çözülen 5 Sistemik Kriz

Rric00 platformunun önceki fazlarında C Ephemeral Runner, Linux çekirdeğine özgü POSIX sistem çağrılarına (`fork()`, `execve()`, `pipe()`, `waitpid()`, `sys/socket.h`, `sys/prctl.h`, `memfd_create()`) doğrudan bağımlı olarak geliştirilmiştir. Ancak kurumsal güvenlik denetimlerinin (EDR, SIEM, SOC doğrulaması) en kritik hedefleri Active Directory Etki Alanı Denetleyicileri (Domain Controller), kurumsal Exchange/SQL sunucuları ve Windows iş istasyonlarıdır. 

Windows ortamında güvenli, atomik ve deterministik bir doğrulama gerçekleştirmek için aşağıdaki 5 kritik sistemik kriz çözülür:

1. **Linux POSIX Bağımlılığı ve Windows İşletim Sistemi Boşluğu (The POSIX Lock-in):**  
   Windows NT çekirdeğinde `fork()` veya `memfd_create()` sistem çağrıları bulunmaz. Süreç oluşturma mantığı `CreateProcessA` mimarisine dayanır. Kod tabanında POSIX çağrılarının doğrudan yer alması, Windows üzerinde derlemeyi ve çalıştırmayı imkansız kılmaktadır. Çözüm: Süreç, ağ, bellek, zaman ve arayüz çağrılarının `runner/include/hal/` altında C11 sözleşmeleriyle soyutlanmasıdır.
2. **Windows Üzerinde Yetim Süreç (Orphan Process) Riski ve Win32 Job Object Zorunluluğu:**  
   Windows'ta ebeveyn süreç çöktüğünde veya aniden sonlandığında (`SIGKILL` benzeri sonlandırmalarda), oluşturulan alt süreçler (örneğin eklentiyi çalıştıran `powershell.exe` veya ikili test araçları) sistemde yetim (orphan) kalır. [`GEMINI.md`](file:///home/ghost/Masaüstü/Rric00/GEMINI.md) madde 1.2 ve 5.3 gereğince kötü amaçlı yazılım taktikleri (Process Hollowing, reflective DLL loading, APC injection vb.) kesinlikle yasaktır. Çözüm: Windows NT çekirdeğinin sağladığı meşru **Win32 Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)** mekanizması ile ebeveyn handle kapandığı anda tüm alt ve torun süreçlerin çekirdek tarafından anında ve istisnasız imha edilmesidir.
3. **Anonim Boru (Anonymous Pipe) Tampon Tıkanması (Deadlock) Krizi:**  
   Windows ve Linux boru tamponları sınırlıdır (Windows'ta varsayılan 4 KB - 64 KB). Alt süreç tamponu aşan miktarda veri (stdout/stderr) yazdığında boruda bloke kalır (`WriteFile` askıda kalır); ana süreç ise `WaitForSingleObject` çağrısında alt sürecin bitmesini beklediği için sistem ölümcül kilitlenmeye (deadlock) girer. Çözüm: `PeekNamedPipe` ve zaman aşımlı non-blocking döngü ile borunun eşzamanlı olarak tüketilmesi ve tamponun asla dolmasına izin verilmemesidir.
4. **Derleyici Ölü Kod Eliminasyonu (DCE) ve Bellek Kalıntı Riski (Dead Store Elimination):**  
   Hassas oturum anahtarları, kanıt verileri ve token payload'ları bellekten temizlenirken standart `memset()` kullanıldığında, derleyiciler (MSVC `/O2` veya GCC) bellek alanının bir daha okunmayacağını analiz ederek bu çağrıyı optimize edip kaldırır. Çözüm: Linux'ta `explicit_bzero` / C11 `memset_s`, Windows'ta ise Win32 API garantili `SecureZeroMemory` fonksiyonunun HAL seviyesinde zorunlu kılınmasıdır.
5. **Winsock2 ve Konsol Sinyal Farklılıkları:**  
   Windows'ta ağ soketleri açılmadan önce `WSAStartup`, işlem sonunda `WSACleanup` gereklidir; soketler `int` değil `SOCKET` (uintptr) tipindedir. Ayrıca Windows'ta POSIX `SIGINT`/`SIGTERM` sinyalleri yerine `SetConsoleCtrlHandler` konsol olayları (`CTRL_C_EVENT`, `CTRL_CLOSE_EVENT`) çalışır. HAL katmanı bu iki farklı paradigmayı şeffaf tek bir arayüz arkasında birleştirir.

---

## 2. Çapraz Platform HAL ve Süreç İzolasyon Mimarisi

```mermaid
flowchart TD
    subgraph ControlPlane ["Control Plane (Go v3)"]
        TaskDispatch["Görev Yetkilendirme & Dispatch"]
    end

    subgraph CRunnerCore ["C Ephemeral Runner Çekirdeği"]
        MainLoop["Runner Main Loop & Session FSM"]
        ScopeVerify["İki Aşamalı Fail-Closed Kapsam (Faz 10)"]
        Executor["Görev Yürütücü (Executor Engine)"]
    end

    subgraph HAL_Interface ["HAL (Hardware/OS Abstraction Layer)"]
        HAL_Proc["rico_hal_process.h<br/>Sandboxed Process Execution"]
        HAL_Net["rico_hal_net.h<br/>Transport & Sockets"]
        HAL_Mem["rico_hal_memory.h<br/>Zero-Residue Memory"]
        HAL_Time["rico_hal_time.h<br/>Monotonic Watchdog"]
        HAL_NIC["rico_hal_interface.h<br/>Local NIC Enumeration"]
    end

    subgraph Linux_Backend ["Linux OS Backend (musl-static / glibc)"]
        L_Proc["fork() + execve()<br/>prctl(PR_SET_PDEATHSIG, SIGKILL)"]
        L_Net["POSIX Sockets (sys/socket.h)<br/>poll() Non-blocking I/O"]
        L_Mem["explicit_bzero() / volatile wipe"]
        L_Time["clock_gettime(CLOCK_MONOTONIC)"]
        L_NIC["getifaddrs() (AF_INET/AF_INET6)"]
    end

    subgraph Windows_Backend ["Windows NT Backend (MSVC / MinGW-w64)"]
        W_Proc["CreateProcessA(CREATE_SUSPENDED)<br/>Win32 Job Object (KILL_ON_JOB_CLOSE)"]
        W_Net["Winsock2 (WSAStartup / WSACleanup)<br/>SOCKET & select()"]
        W_Mem["SecureZeroMemory()"]
        W_Time["GetTickCount64() / QPC"]
        W_NIC["GetAdaptersAddresses() (IP_ADAPTER_ADDRESSES)"]
    end

    ControlPlane -->|"Wire Protocol v3"| MainLoop
    MainLoop --> ScopeVerify
    ScopeVerify --> Executor
    Executor --> HAL_Proc
    MainLoop --> HAL_Net
    MainLoop --> HAL_Mem
    ScopeVerify --> HAL_NIC
    Executor --> HAL_Time

    HAL_Proc -.->|"#if defined(__linux__)"| L_Proc
    HAL_Net -.->|"#if defined(__linux__)"| L_Net
    HAL_Mem -.->|"#if defined(__linux__)"| L_Mem
    HAL_Time -.->|"#if defined(__linux__)"| L_Time
    HAL_NIC -.->|"#if defined(__linux__)"| L_NIC

    HAL_Proc ==>|"#if defined(_WIN32)"| W_Proc
    HAL_Net ==>|"#if defined(_WIN32)"| W_Net
    HAL_Mem ==>|"#if defined(_WIN32)"| W_Mem
    HAL_Time ==>|"#if defined(_WIN32)"| W_Time
    HAL_NIC ==>|"#if defined(_WIN32)"| W_NIC
```

### Windows Win32 Job Object ve Boru Tampon Akış Diyagramı

```mermaid
sequenceDiagram
    autonumber
    participant Runner as C Runner (Windows HAL)
    participant Kernel as Windows NT Kernel Object Manager
    participant Job as Win32 Job Object
    participant Child as Alt Süreç (cmd/powershell/tool)
    participant Pipe as Anonymous Pipe Buffer (Stdout/Err)

    Note over Runner, Kernel: 1. Anonim Borular ve Güvenli Job Object Kurulumu
    Runner->>Kernel: CreatePipe(h_stdout_read, h_stdout_write)
    Runner->>Kernel: CreateJobObjectA(NULL, NULL)
    Kernel-->>Job: Job Handle
    Runner->>Job: SetInformationJobObject(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
    
    Note over Runner, Child: 2. Askıya Alınmış Süreç Başlatma ve Job'a Bağlama
    Runner->>Kernel: CreateProcessA(CREATE_SUSPENDED, StdOutput=h_stdout_write)
    Kernel-->>Child: Process Spawned (Suspended)
    Runner->>Job: AssignProcessToJobObject(Child Handle)
    Runner->>Kernel: CloseHandle(h_stdout_write) [EOF Algısı İçin Zorunlu]
    Runner->>Child: ResumeThread(Child Main Thread)

    Note over Runner, Pipe: 3. Deadlock Savunmalı Non-Blocking Eşzamanlı Okuma
    loop Görev Tamamlanana veya Watchdog Aşılana Kadar
        Runner->>Pipe: PeekNamedPipe(h_stdout_read, &bytes_avail)
        alt Boruda Veri Varsa (bytes_avail > 0)
            Runner->>Pipe: ReadFile(h_stdout_read, buffer, bytes_avail)
            Runner->>Runner: Çıktıyı RAM Tamponuna Kaydet (Diske Yazılmaz)
        end
        Runner->>Child: WaitForSingleObject(Child Process, 50ms)
        alt Süreç Sona Erdiyse
            Runner->>Runner: Döngüyü Sonlandır
        else Watchdog Aşımı (Timeout)
            Runner->>Job: TerminateJobObject(Job Handle, 142)
            Note over Job, Child: Çekirdek Seviyesinde Tüm Alt Ağaç İmha Edilir
        end
    end

    Note over Runner, Kernel: 4. Kapanış ve Sıfır Yetim Süreç Garantisi
    Runner->>Kernel: CloseHandle(Child Process)
    Runner->>Kernel: CloseHandle(Job Handle)
    Note over Kernel: Ebeveyn Kapandığı Anda Kalan Tüm Süreçler Çekirdek Tarafından Öldürülür
    Runner->>Runner: SecureZeroMemory(&session_keys, sizeof(...))
```

---

## 3. HAL Arayüz ve Veri Yapıları Şeması

Soyutlama arayüzleri `runner/include/hal/` dizini altında modüler olarak yapılandırılır:

```
runner/
├── include/
│   ├── hal/
│   │   ├── rico_hal.h             # Birleşik HAL başlık dosyası
│   │   ├── rico_hal_process.h     # Süreç oluşturma, izleme, kill ve Job Object arayüzü
│   │   ├── rico_hal_net.h         # Soket, Winsock2/POSIX bağlantı, send, recv, close
│   │   ├── rico_hal_memory.h      # Garantili bellek sıfırlama (SecureZeroMemory / explicit_bzero)
│   │   ├── rico_hal_time.h        # Monotonik saat, zaman aşımı ve yüksek hassasiyetli watchdog
│   │   └── rico_hal_interface.h   # Yerel ağ arayüzü (NIC) keşfi ve IP eşleme
│   └── ...
└── src/
    ├── hal/
    │   ├── linux/
    │   │   ├── hal_linux_process.c
    │   │   ├── hal_linux_net.c
    │   │   ├── hal_linux_memory.c
    │   │   ├── hal_linux_time.c
    │   │   └── hal_linux_interface.c
    │   └── windows/
    │       ├── hal_windows_process.c
    │       ├── hal_windows_net.c
    │       ├── hal_windows_memory.c
    │       ├── hal_windows_time.c
    │       └── hal_windows_interface.c
    └── ...
```

### 3.1. Süreç HAL Arayüzü (`runner/include/hal/rico_hal_process.h`)

```c
#ifndef RICO_HAL_PROCESS_H
#define RICO_HAL_PROCESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RICO_HAL_MAX_OUTPUT_BYTES (1024 * 1024) /* 1 MB azami RAM çıktısı */

typedef struct {
    int exit_code;
    int term_signal;
    bool timed_out;
    bool execution_failed;
    char error_message[256];
    char *stdout_buf;
    size_t stdout_len;
    char *stderr_buf;
    size_t stderr_len;
} rico_hal_process_result_t;

typedef struct {
    const char *executable;
    const char *command_line;
    char *const *argv;
    char *const *envp;
    const char *stdin_data;
    size_t stdin_len;
    uint32_t timeout_seconds;
    size_t max_output_bytes;
} rico_hal_process_params_t;

int rico_hal_process_spawn_sandboxed(
    const rico_hal_process_params_t *params,
    rico_hal_process_result_t *out_result
);

void rico_hal_process_terminate_active(void);
void rico_hal_setup_emergency_handlers(void (*cleanup_cb)(void));

#endif /* RICO_HAL_PROCESS_H */
```

### 3.2. Bellek HAL Arayüzü (`runner/include/hal/rico_hal_memory.h`)

```c
#ifndef RICO_HAL_MEMORY_H
#define RICO_HAL_MEMORY_H

#include <stddef.h>

#if defined(_WIN32)
#include <windows.h>
static inline void rico_hal_secure_zero(void *ptr, size_t len) {
    if (ptr && len > 0) {
        SecureZeroMemory(ptr, len);
    }
}
#elif defined(__linux__)
#include <string.h>
static inline void rico_hal_secure_zero(void *ptr, size_t len) {
    if (ptr && len > 0) {
#if defined(__GLIBC__) && !defined(__UCLIBC__)
        explicit_bzero(ptr, len);
#else
        volatile unsigned char *p = (volatile unsigned char *)ptr;
        while (len--) *p++ = 0;
#endif
    }
}
#endif

#endif /* RICO_HAL_MEMORY_H */
```

### 3.3. Ağ HAL Arayüzü (`runner/include/hal/rico_hal_net.h`)

```c
#ifndef RICO_HAL_NET_H
#define RICO_HAL_NET_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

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
int  rico_hal_socket_send(rico_socket_t s, const void *buf, size_t len);
int  rico_hal_socket_recv(rico_socket_t s, void *buf, size_t len);
int  rico_hal_socket_close(rico_socket_t s);

#endif /* RICO_HAL_NET_H */
```

---

## 4. 18 Atomik Commit / 9 Blok Uygulama Planı (Yukarıdan Aşağıya Dağılım)

### [BÖLÜM 1: 0x4nyroot] Commit 1 - 9: HAL Mimari İskeleti, Linux HAL, Windows HAL Çekirdeği, Refaktör ve Linux Birim Testleri [TAMAMLANDI]

#### Blok 1: Planlama, HAL Ana Arayüzleri ve Dizin Hiyerarşisi
- [x] **Commit 1:** `docs(plan): add Phase 11 Cross-Platform Runner HAL implementation plan`
  - `plan/PHASE11_IMPLEMENTATION_PLAN.md` oluşturulması.
  - `plan/SCOPE.md` yol haritası ve Faz 11 durumunun güncellenmesi.
- [x] **Commit 2:** `feat(runner/hal): define core HAL header interfaces for process, net, memory, time and interface`
  - `runner/include/hal/rico_hal.h`: Ana kapsayıcı başlık dosyası.
  - `runner/include/hal/rico_hal_process.h`: Süreç başlatma, sınırlandırma ve parametre yapıları.
  - `runner/include/hal/rico_hal_net.h`: `rico_socket_t` ve soket yaşam döngüsü arayüzü.
  - `runner/include/hal/rico_hal_memory.h`: `rico_hal_secure_zero` inline sıfırlama fonksiyonu.
  - `runner/include/hal/rico_hal_time.h`: `rico_hal_get_monotonic_ms` ve yüksek hassasiyetli saat sözleşmesi.
  - `runner/include/hal/rico_hal_interface.h`: Yerel IP keşfi ve doğrulama arayüzü.

#### Blok 2: Linux HAL İmplementasyonu (Süreç, Bellek, Zaman, Ağ ve Arayüz)
- [x] **Commit 3:** `feat(runner/hal/linux): implement Linux process HAL with fork, execve, pipe and prctl PDEATHSIG`
  - `runner/src/hal/linux/hal_linux_process.c`: POSIX `fork`, `execve`, çift anonim boru (pipe), `prctl(PR_SET_PDEATHSIG, SIGKILL)` alt süreç güvenliği ve `poll()` ile non-blocking okuma döngüsü.
  - `rico_hal_process_terminate_active` ile `kill(pid, SIGKILL)` ve zombi temizliği (`waitpid`).
- [x] **Commit 4:** `feat(runner/hal/linux): implement Linux memory, time, net and interface HAL modules`
  - `runner/src/hal/linux/hal_linux_memory.c`: `explicit_bzero` / glibc & musl uyumlu bellek sıfırlama.
  - `runner/src/hal/linux/hal_linux_time.c`: `clock_gettime(CLOCK_MONOTONIC)` ile milisaniye hesabı.
  - `runner/src/hal/linux/hal_linux_net.c`: POSIX TCP soket bağlantısı, `SO_RCVTIMEO`/`SO_SNDTIMEO`, send/recv sarmalayıcıları.
  - `runner/src/hal/linux/hal_linux_interface.c`: Faz 10 `getifaddrs` mantığının HAL arayüzüne taşınması.

#### Blok 3: Windows HAL Bellek, Monotonik Zaman ve Winsock2 Ağ Modülü
- [x] **Commit 5:** `feat(runner/hal/windows): implement Windows memory with SecureZeroMemory and monotonic time HAL`
  - `runner/src/hal/windows/hal_windows_memory.c`: `SecureZeroMemory` çağrısı ile derleyici DCE eliminasyonunu engelleyen bellek temizliği.
  - `runner/src/hal/windows/hal_windows_time.c`: `GetTickCount64()` veya `QueryPerformanceCounter()` ile saat kaymasından etkilenmeyen monotonik zaman ölçümü.
- [x] **Commit 6:** `feat(runner/hal/windows): implement Windows network HAL with Winsock2 initialization and sockets`
  - `runner/src/hal/windows/hal_windows_net.c`: `rico_hal_net_init` içinde `WSAStartup(MAKEWORD(2,2))`, `rico_hal_net_cleanup` içinde `WSACleanup()`.
  - `rico_hal_socket_connect`, `rico_hal_socket_send`, `rico_hal_socket_recv`, `rico_hal_socket_close` Winsock2 implementasyonları (`closesocket`, `WSAEWOULDBLOCK` denetimleri).

#### Blok 4: C Runner Çekirdeğinin HAL Arayüzlerine Refaktör Edilmesi
- [x] **Commit 7:** `refactor(runner/executor): decouple executor from direct POSIX calls and integrate with rico_hal_process`
  - `runner/src/executor.c` ve `runner/include/executor.h`: Doğrudan `fork()`, `execve()`, `pipe()` bağımlılıklarının temizlenmesi; tüm süreç çalıştırma mantığının `rico_hal_process_spawn_sandboxed` üzerinden yürütülmesi.
  - Linux `memfd_create` mantığının Linux HAL altında modülerleştirilmesi.
- [x] **Commit 8:** `refactor(runner/network): decouple network.c and integrate with rico_hal_net abstraction`
  - `runner/src/network.c` ve `runner/include/network.h`: Doğrudan `sys/socket.h` yerine `rico_hal_net.h` soyutlamasına bağlanması.
  - Taşınabilir soket tipi `rico_socket_t` ve hata yönetimi dönüşümü.

#### Blok 5: Linux HAL Birim Testleri & ASan/UBSan Doğrulaması
- [x] **Commit 9:** `test(runner/hal): add comprehensive C unit tests for Linux HAL implementations under ASan`
  - `tests/runner/test_hal_linux.c`: Linux süreç çalıştırma (`echo`, `sleep`), zaman aşımı watchdog sonlandırması (`SIGKILL`), bellek sıfırlama doğrulaması, monotonik zaman tutarlılığı, yerel IP keşfi ve döngüsel TCP soket testleri.
  - `Makefile` test hedefine ekleme; AddressSanitizer (`-fsanitize=address,undefined`) altında 0 sızıntı ile doğrulama.

---

### [BÖLÜM 2: Mehmet8-Dev] Commit 10 - 18: Win32 Job Object İzolasyonu, Deadlock Önleme, Konsol Olayları, Çapraz Derleme ve Kabul Testi [TAMAMLANDI]

#### Blok 6: Windows Win32 Job Objects ve Sandboxed Süreç İzolasyonu
- [x] **Commit 10:** `feat(runner/hal/windows): implement Win32 Job Object confinement with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
  - `runner/src/hal/windows/hal_windows_process.c`: `CreateJobObjectA` oluşturma, `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` yapılandırması.
  - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION` limit bayraklarının çekirdeğe tescil edilmesi.
- [x] **Commit 11:** `feat(runner/hal/windows): implement Windows process spawning with CREATE_SUSPENDED and job assignment`
  - `runner/src/hal/windows/hal_windows_process.c`: `CreateProcessA` çağrısının `CREATE_SUSPENDED | CREATE_NO_WINDOW` bayraklarıyla icra edilmesi.
  - Alt sürecin ana iş parçacığı serbest bırakılmadan önce `AssignProcessToJobObject(h_job, pi.hProcess)` ile kilitlenmesi, ardından `ResumeThread(pi.hThread)` ile başlatılması.

#### Blok 7: Windows Anonymous Pipe Non-blocking Okuma & Deadlock Önleme
- [x] **Commit 12:** `feat(runner/hal/windows): implement concurrent pipe draining with PeekNamedPipe and timeout watchdog`
  - `runner/src/hal/windows/hal_windows_process.c`: 64 KB boru tıkanması deadlock krizini çözen asenkron tüketim motoru.
  - `PeekNamedPipe` ile borudaki bayt miktarını sorgulama, `ReadFile` ile parçalı okuma, 50 ms dilimlerle `WaitForSingleObject` döngüsü ve zaman aşımında `TerminateJobObject(h_job, 142)` ile tüm alt ağacı budama.
- [x] **Commit 13:** `feat(runner/hal/windows): implement Windows local network interface enumeration using GetAdaptersAddresses`
  - `runner/src/hal/windows/hal_windows_interface.c`: `GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, ...)` ile adaptör taraması, Unicast IP adreslerinin token hedef IP'si ile eşleştirilmesi (`iphlpapi.lib` bağımlılığı).

#### Blok 8: Sinyal & Acil Durum Konsol İşleyicileri ve Temizlik Entegrasyonu
- [x] **Commit 14:** `feat(runner/cleanup): integrate SetConsoleCtrlHandler for Windows and unify emergency abort in HAL`
  - `runner/src/cleanup.c`: Windows üzerinde `SetConsoleCtrlHandler` kaydı (`CTRL_C_EVENT`, `CTRL_CLOSE_EVENT`, `CTRL_LOGOFF_EVENT`, `CTRL_SHUTDOWN_EVENT`).
  - Acil durumda aktif Job Object veya child process'in sonlandırılması, RAM arenanın `rico_hal_secure_zero` ile sıfırlanması.
- [x] **Commit 15:** `refactor(runner/main): adapt runner main entry point to use unified HAL initialization and cleanup`
  - `runner/src/main.c`: Başlangıçta `rico_hal_net_init()` ve `rico_hal_setup_emergency_handlers()`, sonlanırken `rico_hal_net_cleanup()` çağrılarının eklenmesi; platformlar arası temiz giriş/çıkış hattı.

#### Blok 9: Derleme Pipeline'ı, E2E Testler ve Kabul Duman Testi
- [x] **Commit 16:** `build(runner): add musl-static and MinGW cross-compilation targets to Makefile`
  - `runner/Makefile`: `musl-gcc` ile `%100 bağımsız statik Linux ikilisi` (`make musl`), `x86_64-w64-mingw32-gcc` ile `Windows PE EXE` (`make windows`) hedefleri.
  - Windows hedefine `-lws2_32 -liphlpapi` bağlama bayraklarının eklenmesi.
- [x] **Commit 17:** `test(runner/hal): add Windows/MinGW HAL unit tests and process confinement verification`
  - `tests/runner/test_hal_windows_mock.c`: Windows HAL süreç mantığı, mock pipe akışı, Job Object konfigürasyon doğrulaması ve Winsock2 yaşam döngüsü testleri.
- [x] **Commit 18:** `test(smoke): implement and verify scripts/phase11_runner_hal_smoke_test.sh`
  - `scripts/phase11_runner_hal_smoke_test.sh`: Linux musl-static derlemesi, MinGW Windows PE derlemesi, Linux HAL süreç/watchdog testi, 1 MB pipe tampon testi (deadlock yok), bellek sıfırlama denetimi ve ASan 0-sızıntı doğrulamasını uçtan uca çalıştıran duman testi betiği.

---

## 5. Doğrulama Ölçütleri ve Başarı Kriterleri (Strict KPIs)

[`GEMINI.md`](file:///home/ghost/Masaüstü/Rric00/GEMINI.md) mühendislik dürüstlüğü ve kesinlik kuralları uyarınca Faz 11 başarı kriterleri matematiksel ve somut çıktılarla tanımlanmıştır:

| Metrik / Kontrol Noktası | Hedef Değer | Doğrulama Yöntemi |
| :--- | :--- | :--- |
| **Windows Yetim Süreç (Orphan Process)** | **0 Yetim Süreç (%100 Kesinlik)** | Runner aniden `SIGKILL` / `TerminateProcess` ile öldürüldüğünde, Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) sayesinde altındaki tüm komut süreçlerinin anında kernel tarafından imha edilmesi. |
| **Boru Tampon Kilitlenmesi (Deadlock)** | **0 Kilitlenme (%100 Akış)** | Alt süreç 1 MB veri (stdout/stderr) bastığında `PeekNamedPipe` / non-blocking okuyucunun bloke kalmadan veriyi RAM'e aktarması ve sürecin zamanında sonlanması. |
| **Garantili Bellek Sıfırlama** | **0 Bayt Artık Veri** | `SecureZeroMemory` (Win32) ve `explicit_bzero` (Linux) çağrılarının derleyici Dead Store Elimination (DCE) optimizasyonuyla silinmediğinin sembol/disassembly ve test seviyesinde teyit edilmesi. |
| **Statik Bağımlılık (Linux musl)** | **%100 Bağımsız Statik ELF** | `ldd bin/rico_runner_musl` komutunun `"not a dynamic executable"` çıktısı vermesi; hedef sistemde libc/glibc aramaması. |
| **Windows Bağımlılık Sınırı** | **Sadece Çekirdek DLL'leri** | `objdump -p bin/rico_runner.exe` ile sadece `KERNEL32.dll`, `WS2_32.dll`, `IPHLPAPI.dll` harici hiçbir üçüncü taraf DLL'e ihtiyaç duymaması. |
| **Bellek Sızıntısı (Memory Leak)** | **0 bayt (Kesin Sıfır)** | HAL testlerinin AddressSanitizer (`-fsanitize=address`) ve Valgrind altında `definitely_lost = 0`, `indirectly_lost = 0` ile geçmesi. |
| **Zaman Tutarlılığı (Watchdog)** | **±50 ms Kesinlik** | 500 ms verilen zaman aşımında alt sürecin 500-550 ms aralığında sonlandırılıp `timed_out = true` bayrağının üretilmesi. |
| **PostgreSQL Port Kuralı** | **Kesinlikle 5099** | Proje genelinde ve bağlantı havuzlarında GEMINI.md gereğince 5099 portuna tam uyum. |
