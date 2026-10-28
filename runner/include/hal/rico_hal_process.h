#ifndef RICO_HAL_PROCESS_H
#define RICO_HAL_PROCESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RICO_HAL_MAX_OUTPUT_BYTES ((size_t)1024 * 1024) /* 1 MB azami RAM tamponu */

typedef struct {
    int exit_code;            /* Alt sürecin çıkış kodu */
    int term_signal;          /* Sinyal ile sonlandırıldıysa sinyal numarası */
    bool timed_out;           /* Watchdog süresi aşıldı mı? */
    bool execution_failed;    /* Süreç başlatma veya boru oluşturma hatası var mı? */
    char error_message[256];  /* İnsan tarafından okunabilir hata açıklaması */
    char *stdout_buf;         /* RAM üzerinde tutulan stdout çıktısı */
    size_t stdout_len;        /* stdout bayt uzunluğu */
    char *stderr_buf;         /* RAM üzerinde tutulan stderr çıktısı */
    size_t stderr_len;        /* stderr bayt uzunluğu */
} rico_hal_process_result_t;

typedef struct {
    const char *executable;   /* Çalıştırılacak ikili yol (NULL olabilir) */
    const char *command_line; /* Komut satırı dizgisi (Windows veya shell için) */
    char *const *argv;        /* Argüman vektörü (POSIX için NULL ile biten dizi) */
    char *const *envp;        /* Ortam değişkenleri */
    const char *stdin_data;   /* In-memory girdi tamponu (NULL olabilir) */
    size_t stdin_len;         /* Girdi uzunluğu */
    uint32_t timeout_seconds; /* İzin verilen azami süre (saniye) */
    size_t max_output_bytes;  /* Azami çıktı boyutu (0 ise RICO_HAL_MAX_OUTPUT_BYTES) */
} rico_hal_process_params_t;

/**
 * rico_hal_process_spawn_sandboxed:
 * İşletim sistemine uygun sandboxing altında alt süreci başlatır,
 * anonim boruları kilitlenme (deadlock) oluşturmadan eşzamanlı tüketir ve
 * sonuçları doldurur.
 */
int rico_hal_process_spawn_sandboxed(
    const rico_hal_process_params_t *params,
    rico_hal_process_result_t *out_result
);

/**
 * rico_hal_process_terminate_active:
 * Varsa halihazırda yürütülen alt süreci anında öldürür (Linux SIGKILL / Windows TerminateJobObject).
 */
void rico_hal_process_terminate_active(void);

/**
 * rico_hal_setup_emergency_handlers:
 * Sinyalleri (SIGINT, SIGTERM) veya Windows Console Control olaylarını yakalayıp
 * acil durum temizlik callback'ini bağlar.
 */
void rico_hal_setup_emergency_handlers(void (*cleanup_cb)(void));

#endif /* RICO_HAL_PROCESS_H */
