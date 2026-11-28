#ifndef RUNNER_EXECUTOR_H
#define RUNNER_EXECUTOR_H

#include "arena.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#if defined(_MSC_VER) && !defined(RICO_PID_T_DEFINED)
#define RICO_PID_T_DEFINED
typedef int pid_t;
#endif

/* ============================================================================
 * SABİTLER (CONSTANTS)
 * ============================================================================ */

/* Maksimum komut satırı argümanı sayısı */
#define EXECUTOR_MAX_ARGS 64

/* Varsayılan POSIX watchdog zaman aşımı süresi (saniye cinsinden) */
#define EXECUTOR_DEFAULT_TIMEOUT 30

/* Akış başına (stdout/stderr) bellek arenasında ayrılabilecek azami tampon boyutu (1 MB) */
#define EXECUTOR_MAX_OUTPUT_BYTES ((size_t)1024 * 1024)

/* ============================================================================
 * VERİ YAPILARI (DATA STRUCTURES)
 * ============================================================================ */

/**
 * executor_params_t:
 * Doğrudan disk üzerindeki bir ikili dosyayı (binary) güvenli kovan içinde
 * çalıştırmak için gerekli giriş parametrelerini tanımlar.
 */
typedef struct {
    const char *executable;   /* Çalıştırılacak ikili dosyanın mutlak/göreli yolu (örn: /bin/uname) */
    char *const *argv;        /* Argüman vektörü (NULL ile sonlandırılmış dizi) */
    char *const *envp;        /* Ortam değişkenleri dizisi (NULL verilirse mevcut environ kullanılır) */
    uint32_t timeout_seconds; /* Görev için izin verilen azami süre (0 verilirse varsayılan 30s) */
    size_t max_output_bytes;  /* stdout/stderr için ayrılacak maksimum bayt (0 verilirse varsayılan 1MB) */
} executor_params_t;

/**
 * executor_result_t:
 * Yürütme işlemi sonucunda toplanan adli telemetri ve çıktı verilerini tutar.
 * Tüm tamponlar hedef makinenin RAM'inde tutulur; diske asla geçici dosya yazılmaz.
 */
typedef struct {
    int exit_code;            /* Alt sürecin normal çıkış kodu (WEXITSTATUS, örn: 0 veya 42) */
    int term_signal;          /* Süreç sinyal ile öldürüldüyse sinyal numarası (WTERMSIG, örn: SIGKILL) */
    bool timed_out;           /* Watchdog süresi aşıldı ve süreç zorla sonlandırıldı mı? */
    bool execution_failed;    /* fork, pipe, access veya execve seviyesinde hata oluştu mu? */
    char error_message[256];  /* Hata durumunda insan tarafından okunabilir hata açıklaması */

    /* Bellek içi (In-Memory) yakalanan akışlar (Sıfır Disk İzi Garantisi) */
    char *stdout_buf;         /* Standart çıktı verisi (bellek arenasından tahsis edilir, NULL-terminated) */
    size_t stdout_len;        /* Standart çıktının net bayt uzunluğu */
    char *stderr_buf;         /* Standart hata verisi (bellek arenasından tahsis edilir, NULL-terminated) */
    size_t stderr_len;        /* Standart hatanın net bayt uzunluğu */
} executor_result_t;

/**
 * executor_memfd_params_t:
 * Hedef diske hiçbir dosya yazmadan, doğrudan bellek (RAM) üzerinde bulunan
 * bir script veya ELF ikili dosyasını Linux memfd_create() ile çalıştırmak için parametreler.
 */
typedef struct {
    const char *name;              /* Bellek tanımlayıcısı için etiket (örn: "rico_probe") */
    const uint8_t *payload_data;   /* RAM'deki ikili dosya veya script baytları (örn: #!/bin/sh...) */
    size_t payload_len;            /* Payload verisinin bayt cinsinden uzunluğu */
    char *const *argv;             /* Sürece iletilecek argüman vektörü */
    char *const *envp;             /* Ortam değişkenleri vektörü (NULL ise mevcut environ) */
    uint32_t timeout_seconds;      /* Watchdog zaman aşımı süresi */
    size_t max_output_bytes;       /* stdout/stderr için ayrılacak azami bayt sınırı */
} executor_memfd_params_t;

/* ============================================================================
 * FONKSİYON SÖZLEŞMELERİ (FUNCTION CONTRACTS)
 * ============================================================================ */

/**
 * executor_run:
 * Belirtilen ikili dosyayı izole bir alt süreçte (fork + execve) çalıştırır.
 * 
 * Güvenlik ve Mimari İlkeler:
 * 1. Shell enjeksiyonlarını önlemek için asla system() kullanmaz.
 * 2. Standart çıktı ve hata akışlarını anonim POSIX boruları (pipe) ile doğrudan arena belleğine çeker.
 * 3. Alt sürecin PID'sini watchdog temizleyicisine kaydeder (yetim süreç oluşumu engellenir).
 * 4. Dosya varlığı ve yetkisini fail-closed prensibiyle access() ile önceden doğrular.
 * 
 * @param params Çalıştırma parametreleri
 * @param arena  Çıktı tamponlarının tahsis edileceği bellek arenası (NULL olamaz)
 * @param result Sonuçların doldurulacağı yapı (NULL olamaz)
 * @return Normal şekilde yürütülüp tamamlandıysa true, sistem hatası veya timeout durumunda false.
 */
bool executor_run(const executor_params_t *params, memory_arena_t *arena, executor_result_t *result);

/**
 * executor_run_memfd:
 * Bellekteki (RAM) bir script veya ELF yükünü Linux memfd_create() ve fexecve()
 * çağrıları ile diske HİÇBİR DOSYA YAZMADAN tamamen RAM üzerinde çalıştırır.
 * 
 * Bu yöntem kurumsal doğrulama testlerinde /tmp dizinine script bırakarak dosya
 * kalıntısı veya anti-virüs tetiklemesi oluşturma riskini sıfıra indirir.
 * 
 * @param params RAM içi payload parametreleri
 * @param arena  Çıktı tamponlarının tahsis edileceği bellek arenası
 * @param result Yürütme sonuç yapısı
 * @return Başarıyla çalıştırılıp tamamlandıysa true, hata/zaman aşımında false.
 */
bool executor_run_memfd(const executor_memfd_params_t *params, memory_arena_t *arena, executor_result_t *result);

/**
 * executor_run_payload:
 * Ağ üzerinden alınan dinamik komut veya script yükünü (payload) diske yazmadan
 * doğrudan RAM (memfd) üzerinde güvenli kovan içinde çalıştırır.
 */
bool executor_run_payload(const uint8_t *payload, size_t payload_len,
                          uint32_t timeout_sec, memory_arena_t *arena,
                          executor_result_t *result);

/**
 * executor_drain_and_reap:
 * Non-blocking polling drain of stdout and stderr pipes with watchdog reaper.
 */
bool executor_drain_and_reap(pid_t pid, int stdout_pipe[2], int stderr_pipe[2],
                            uint32_t timeout_sec, size_t max_out,
                            executor_result_t *result);

#endif // RUNNER_EXECUTOR_H
