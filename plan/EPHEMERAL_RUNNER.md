# ⚡ Rric00 (Rico) — C Ephemeral Runner Mimarisi (Probe Deep Dive)

> **Dil:** Saf C (C11 Standardı)  
> **Derleme:** `musl-gcc -static -O2` (Sıfır Harici Dinamik Bağımlılık)  
> **Felsefe:** "In-situ çalış, kanıtı topla, belleği sıfırla, iz bırakmadan yok ol"  
> **Dürüstlük ve Mühendislik Kuralları:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)

---

## 1. Sıfır Harici Bağımlılık (Zero External Dependencies)

Geleneksel C2 ajanlarının en büyük zaafı, hedef sistemin `glibc` sürümüne bağımlı olmaları (`GLIBC_2.34 not found` hataları) veya Python/OpenSSL gibi paylaşımlı kütüphaneler (`.so` / `.dll`) aramalarıdır. Rric00 Ephemeral Runner'ı şu katı kurallarla inşa edilir:

1. **Statik Musl-libc Bağlama:** Tüm C kodu `musl-libc` ile statik (`-static`) derlenir. Hedef Linux çekirdeği (Kernel 3.10+) üzerinde hiçbir `.so` kütüphanesine ihtiyaç duymadan doğrudan sistem çağrıları (`syscall`) üzerinden çalışır.
2. **Kendi Kendine Yeten Kriptografi:** Ağır `libssl` veya `libcrypto` yerine, kod tabanına gömülü minimal ve denetlenmiş C uygulamaları kullanılır (Ed25519, X25519, ChaCha20-Poly1305, Monocypher veya saf TweetNaCl esintili hafif C modülleri).
3. **Tek İkili Dosya / In-Memory Yürütme:** Disk üzerine gereksiz yardımcı dosyalar bırakılmaz. Gerekirse `memfd_create` sistem çağrısı ile tamamen RAM üzerinde konumlanır.

---

## 2. Bellek Yönetimi ve Bounded Arena Allocator

Bellek parçalanmasını (fragmentation) ve dinamik `malloc`/`free` kaynaklı sızıntıları (memory leaks) tamamen ortadan kaldırmak için **Sabit Boyutlu Bellek Arenası (Fixed Memory Arena)** kullanılır:

```mermaid
flowchart LR
    subgraph RAM_Arena ["Sınırlı Bellek Alanı (Sabit Boyut: 4 MB)"]
        direction LR
        Header["Arena Header\n(Offset: 0)"]
        NetBuf["Ağ Çerçeve Tamponu\n(64 KB)"]
        CryptoScratch["Kriptografik Alan\n(32 KB)"]
        EvidenceArena["Kanıt Biriktirme Alanı\n(3.8 MB)"]
        WipeMark["Wipe Sentinel"]
    end
```

### Güvenli Bellek Sıfırlama (`secure_wipe`) ve Arena Yapısı
```c
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define RUNNER_ARENA_SIZE (4 * 1024 * 1024) // 4 MB Bounded Arena

typedef struct {
    uint8_t buffer[RUNNER_ARENA_SIZE];
    size_t offset;
    size_t capacity;
} memory_arena_t;

static inline void arena_init(memory_arena_t *arena) {
    arena->offset = 0;
    arena->capacity = RUNNER_ARENA_SIZE;
}

static inline void* arena_alloc(memory_arena_t *arena, size_t size) {
    // 8-byte hizalama
    size_t aligned_size = (size + 7) & ~7;
    if (arena->offset + aligned_size > arena->capacity) {
        return NULL; // OOM - Bounded limit aşıldı
    }
    void *ptr = &arena->buffer[arena->offset];
    arena->offset += aligned_size;
    return ptr;
}

/* Derleyicinin optimizasyonla silmesini engelleyen güvenli sıfırlama */
static inline void secure_wipe(void *v, size_t n) {
    volatile uint8_t *p = (volatile uint8_t *)v;
    while (n--) {
        *p++ = 0;
    }
}

static inline void arena_destroy_and_wipe(memory_arena_t *arena) {
    secure_wipe(arena->buffer, arena->capacity);
    arena->offset = 0;
}
```

---

## 3. Ephemeral Yaşam Döngüsü ve Durum Makinesi

Runner, tek bir doğrulamayı icra etmek üzere başlatılır ve işi bittiğinde derhal kendini imha eder. Sürekli arka planda dinleyen bir servis değildir.

```mermaid
stateDiagram-v2
    [*] --> ST_INIT: Süreç Başladı (In-Memory)
    
    ST_INIT --> ST_ATTEST: Control Plane ile mTLS / Ed25519 El Sıkışması
    
    ST_ATTEST --> ST_RECEIVE_TASK: Şifreli Görev Paketini Al
    
    ST_RECEIVE_TASK --> ST_VERIFY_SCOPE: İmzalı Kapsam Tokenını Doğrula
    ST_VERIFY_SCOPE --> ST_TERMINATE_FAIL: Kapsam İhlali / Geçersiz İmza
    
    ST_VERIFY_SCOPE --> ST_EXECUTE: Eklenti / Test Komutunu İcra Et
    
    ST_EXECUTE --> ST_HARVEST: Çıktıları ve Adli Kanıtı Topla
    ST_EXECUTE --> ST_WATCHDOG_TIMEOUT: Süre Aşımı (Max 30s)
    
    ST_WATCHDOG_TIMEOUT --> ST_CLEANUP: Zorunlu Tersine Çevirme (Rollback)
    ST_HARVEST --> ST_CLEANUP: Planlı Temizlik Komutlarını Çalıştır
    
    ST_CLEANUP --> ST_REPORT_EVIDENCE: Kriptografik Kanıtı ve Temizlik Onayını İlet
    
    ST_REPORT_EVIDENCE --> ST_SECURE_WIPE: Tüm Arenayı ve Belleği Sıfırla
    
    ST_SECURE_WIPE --> ST_EXIT: Süreci Kapat (exit 0)
    ST_TERMINATE_FAIL --> ST_SECURE_WIPE
    
    ST_EXIT --> [*]
```

---

## 4. Sinyal Yakalama ve Watchdog Zamanlayıcı

Hedef sistemde runner sürecinin kilitlenip zombi (defunct/unresponsive) kalmasını önlemek için POSIX `alarm()` veya `timerfd` tabanlı bir **Hardware/OS Watchdog** mekanizması devreye alınır:

```c
#include <signal.h>
#include <unistd.h>
#include <stdlib.h>

static memory_arena_t g_arena;
static volatile sig_atomic_t g_keep_running = 1;

void emergency_cleanup_handler(int sig) {
    (void)sig;
    // Acil durum sinyali alındığında derhal belleği temizle ve çık
    arena_destroy_and_wipe(&g_arena);
    _exit(128 + sig);
}

void register_watchdog_and_signals(unsigned int timeout_seconds) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = emergency_cleanup_handler;
    sigemptyset(&sa.sa_mask);

    // Kritik sinyalleri yakala
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGALRM, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);

    // Watchdog alarmını kur (En fazla timeout_seconds çalışabilir)
    alarm(timeout_seconds);
}
```

---

## 5. Güvenli Yürütme Kovanı (Execution Harness)

Runner, eklentiyi veya doğrulama testini doğrudan kendi sürecinde değil, izole bir alt süreç (`fork()` + `execve()`) olarak çalıştırır. Standart çıktı ve hata kanalları anonim POSIX boruları (`pipe()`) ile bellek arenasına aktarılır; asla geçici diske (`/tmp/output.log`) yazılmaz:

```mermaid
flowchart TD
    subgraph ParentRunner ["C Ephemeral Runner (Ana Süreç)"]
        Watchdog["Watchdog Alarm (30s)"]
        PipeIn["Pipe Okuma (In-Memory Buffer)"]
        EvidencePack["Kanıt Şifreleme"]
    end

    subgraph ForkedWorker ["İzole Alt Süreç (Forked Process)"]
        DropPriv["Yetki Kısıtlama (Gerekiyorsa setuid)"]
        Dup2["dup2() stdout/stderr -> Pipe"]
        Exec["execve() Eklenti / Python Runner"]
    end

    ParentRunner -- "fork()" --> ForkedWorker
    ForkedWorker -- "Telemetri Akışı" --> PipeIn
    PipeIn --> EvidencePack
    Watchdog -. "Zaman Aşımında SIGKILL" .-> ForkedWorker
```

### Güvenlik ve Anti-Persistence Garantisi
1. **Asla `system()` Kullanılmaz:** Shell enjeksiyonlarını önlemek için doğrudan `execve` ile kesin parametre dizisi kullanılır.
2. **Kalıntısız Dosya İşlemleri:** Test için diskte dosya oluşturulması zorunluysa (örneğin bir EDR dosya tarama kuralını denemek için), dosya açılır açılmaz `unlink()` edilir veya test biter bitmez POSIX `remove()` çağrılır.
3. **Sıfır Ağ Açıklığı:** Runner yerel port dinlemez (`bind()` / `listen()` yapmaz); yalnızca giden yönde (egress) Control Plane'e tek bir mTLS soketi açar.
