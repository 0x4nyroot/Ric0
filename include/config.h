/*
 * Genel Konfigürasyon
 * config.h
 */

#ifndef CONFIG_H
#define CONFIG_H

/* Versiyon */
#define VERSION_MAJOR  2
#define VERSION_MINOR  0
#define VERSION_PATCH  0
#define VERSION_STRING "2.0.0"

/* V2 — Multi-Threading Ayarları */
#define MAX_CLIENTS      64    /* Eş zamanlı maksimum istemci sayısı */
#define THREAD_POOL_SIZE 16    /* Worker thread havuzu büyüklüğü     */

/* Ağ Ayarları — Derleme sırasında -D bayrakları ile dinamik olarak ezilebilir */
#ifndef DEFAULT_PORT
#define DEFAULT_PORT     4444
#endif

#ifndef DEFAULT_HOST
#define DEFAULT_HOST     "127.0.0.1"
#endif

#define LISTEN_BACKLOG   MAX_CLIENTS

/* Buffer Boyutları */
#define BUFFER_SIZE      4096
#define CMD_OUTPUT_SIZE  65536
#define MAX_PATH_LEN     512

/* Timeout (saniye) */
#define RECV_TIMEOUT_SEC    30
#define SEND_TIMEOUT_SEC    10
#ifndef HEARTBEAT_INTERVAL
#define HEARTBEAT_INTERVAL  30
#endif

/* Özellik Flag'leri — Generator tarafından -D bayrakları ile dinamik açılıp kapatılabilir */
#ifndef ENABLE_CRYPTO
#define ENABLE_CRYPTO       0
#endif

#ifndef ENABLE_FILETRANSFER
#define ENABLE_FILETRANSFER 0
#endif

#ifndef ENABLE_PERSISTENCE
#define ENABLE_PERSISTENCE  0
#endif

#ifndef ENABLE_COMMANDS
#define ENABLE_COMMANDS     0
#endif

#ifndef ENABLE_STEALTH
#define ENABLE_STEALTH      0
#endif

#ifndef MAX_RECONNECT_ATTEMPTS
#define MAX_RECONNECT_ATTEMPTS  0     /* 0 = sınırsız deneme */
#endif
#define HEARTBEAT_TIMEOUT_SEC   10    /* Heartbeat cevabını bekleme süresi */

/* Log Seviyeleri */
#define LOG_LEVEL_ERROR   0
#define LOG_LEVEL_WARN    1
#define LOG_LEVEL_INFO    2
#define LOG_LEVEL_DEBUG   3

#define CURRENT_LOG_LEVEL LOG_LEVEL_DEBUG

#include "log.h"

#ifdef SILENT_MODE
    #define LOG_ERROR(fmt, ...) do {} while(0)    //sessiz mod aktifse log yazma
    #define LOG_WARN(fmt, ...)  do {} while(0)    //sessiz mod aktifse log yazma
    #define LOG_INFO(fmt, ...)  do {} while(0)    //sessiz mod aktifse log yazma
    #define LOG_DEBUG(fmt, ...) do {} while(0)    //sessiz mod aktifse log yazma
#else
    /*
     * Thread-Safe Loglama Makroları:
     * Farklı worker veya listener thread'lerinin log çıktıları birbirini ezmesin
     * diye log_lock() ve log_unlock() ile atomik konsol yazımı sağlanır.
     */
    #define LOG_ERROR(fmt, ...) \
        do { \
            if (CURRENT_LOG_LEVEL >= LOG_LEVEL_ERROR) { \
                log_lock(); \
                fprintf(stderr, "[ERROR] " fmt "\n", ##__VA_ARGS__); \
                fflush(stderr); \
                log_unlock(); \
            } \
        } while(0)

    #define LOG_WARN(fmt, ...) \
        do { \
            if (CURRENT_LOG_LEVEL >= LOG_LEVEL_WARN) { \
                log_lock(); \
                fprintf(stderr, "[WARN]  " fmt "\n", ##__VA_ARGS__); \
                fflush(stderr); \
                log_unlock(); \
            } \
        } while(0)

    #define LOG_INFO(fmt, ...) \
        do { \
            if (CURRENT_LOG_LEVEL >= LOG_LEVEL_INFO) { \
                log_lock(); \
                fprintf(stdout, "[INFO]  " fmt "\n", ##__VA_ARGS__); \
                fflush(stdout); \
                log_unlock(); \
            } \
        } while(0)

    #define LOG_DEBUG(fmt, ...) \
        do { \
            if (CURRENT_LOG_LEVEL >= LOG_LEVEL_DEBUG) { \
                log_lock(); \
                fprintf(stdout, "[DEBUG] " fmt "\n", ##__VA_ARGS__); \
                fflush(stdout); \
                log_unlock(); \
            } \
        } while(0)
#endif

#endif /* CONFIG_H */
