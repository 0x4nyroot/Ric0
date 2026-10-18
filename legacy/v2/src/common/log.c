/*
 * Thread-Safe Loglama İmplementasyonu
 * log.c
 *
 * POSIX pthread mutex kullanarak stdout ve stderr çıktılarını
 * yarış durumlarına (race condition) ve tampon karışmalarına karşı korur.
 */

#include "../../include/log.h"
#include <pthread.h>
#include <stdio.h>

/* Global log kilidi — Statik başlatıcı ile önden hazır hale getirilir */
static pthread_mutex_t g_log_mutex = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_log_initialized = 1;

void log_init(void)
{
    /* Eğer dinamik init gerekirse burada kontrol edilebilir */
    if (!g_log_initialized) {
        pthread_mutex_init(&g_log_mutex, NULL);
        g_log_initialized = 1;
    }
}

void log_cleanup(void)
{
    if (g_log_initialized) {
        pthread_mutex_destroy(&g_log_mutex);
        g_log_initialized = 0;
    }
}

void log_lock(void)
{
    if (g_log_initialized) {
        pthread_mutex_lock(&g_log_mutex);
    }
}

void log_unlock(void)
{
    if (g_log_initialized) {
        pthread_mutex_unlock(&g_log_mutex);
    }
}
