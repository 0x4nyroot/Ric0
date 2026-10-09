#ifndef SESSION_H
#define SESSION_H

#include "platform.h"
#include "crypto.h"
#include "network.h"
#include <pthread.h>
#include <time.h>
#include <errno.h>

/*
 * ══════════════════════════════════════════════════════════════════════════════
 * BİLGİSAYAR MÜHENDİSLİĞİ NOTU: DEADLOCK ÖNLEME VE KİLİT SIRALAMASI (LOCK ORDERING)
 * ══════════════════════════════════════════════════════════════════════════════
 *
 * Çok iş parçacıklı sistemlerde "Circular Wait" (Dairesel Bekleme) koşulunu
 * engellemek için tüm iş parçacıkları kilitleri HER ZAMAN aynı hiyerarşik sırada
 * edinmek (acquire) ZORUNDADIR:
 *
 *   Seviye 0 (En dış) : g_log_mutex          (log.c)       -> Konsol log kilidi
 *   Seviye 1          : mgr.lock             (session.c)   -> Oturum listesi erişimi
 *   Seviye 2          : session->cmd_lock    (session.h)   -> Oturum komut kuyruğu
 *   Seviye 3          : session->resp_lock   (session.h)   -> Oturum yanıt tamponu
 *   Seviye 4 (En iç)  : pool->queue_lock     (thread_pool) -> Görev havuzu kuyruğu
 *
 * KURAL: Bir iş parçacığı Seviye N kilidini tutarken yalnızca Seviye > N kilitlerini
 * talep edebilir. Asla ters sırada kilit alınamaz (ör. resp_lock tutulurken mgr.lock ALINAMAZ).
 * ══════════════════════════════════════════════════════════════════════════════
 */

/*
 * mutex_timedlock_sec — Belirtilen saniye boyunca kilidi almaya çalışır.
 * Kilit alınamazsa (süre aşımı) ETIMEDOUT döner; bu sayede deadlock durumunda
 * sistem sonsuza kadar kilitlenmek yerine hatayı yakalayıp güvenle kurtulabilir.
 */
static inline int mutex_timedlock_sec(pthread_mutex_t *mutex, int sec)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += sec;
    return pthread_mutex_timedlock(mutex, &ts);
}



typedef enum{
    SESSION_DEAD = 0,
    SESSION_IDLE = 1,
    SESSION_ACTIVE = 2
}session_status_t;

typedef struct{
    int  id;       //Benzersiz session ID (1, 2, 3...)
    sock_t socket_fd;     // İstemcinin socket descriptor'ı
    char remote_ip[64];   //Bağlantı IP adresi
    uint16_t remote_port;     //Bağlantı portu
    char hostname[128];     //İstemcinin hostname bilgisi
    char os_info[64];         //İstemcinin OS bilgisi (Linux/Windows)
    char username[64];       //İstemcinin kullanıcı adı
    crypto_ctx_t crypto;      //Session özel şifreleme context'i
    pthread_t thread_id;      //İstemciyi dinleyen thread ID
    session_status_t status;  //Session durumu (DEAD, IDLE, ACTIVE)
    time_t connected_at;      //Session başlangıç zamanı
    time_t last_activity;     //Son aktivite zamanı
    int    ref_count;         //Referans sayacı (Use-after-free koruması)

    /* ── V2-1.3.6: Inter-Thread Communication (Operatör <-> Session Worker) ── */
    char            cmd_buffer[4096];       /* Operatörden iletilen komut              */
    int             cmd_pending;           /* 1 = kuyrukta bekleyen komut var         */
    pthread_mutex_t cmd_lock;              /* Komut kuyruğu erişim kilidi              */
    pthread_cond_t  cmd_ready;             /* Komut hazır condition variable          */

    char            response_buffer[65536]; /* Session worker'dan dönen çıktı         */
    int             response_ready;        /* 1 = operatörün okuması için cevap hazır */
    pthread_mutex_t resp_lock;             /* Cevap erişim kilidi                      */
    pthread_cond_t  resp_done;             /* Cevap hazır condition variable           */
}session_t;


typedef struct{
    session_t **sessions;    // Session'ları tutacağımız dinamik dizi 
    int session_count;     //Aktif session sayısı
    int max_session;       // Maksimum kapasite (config.h'daki MAX_CLIENTS)
    int next_id;          // Yeni bağlanana verilecek otomatik ID
    pthread_mutex_t lock;    //Bu listeye erişimi güvenli yapacak kilit (mutex)
}session_manager_t;

// API Fonksiyon Tanımları

void session_manager_init(int max_clients);    // Global session yöneticisini başlatır
session_t *session_create(net_conn_t *conn);   // Yeni session oluşturur, ID atar ve listeye ekler
void session_remove(int id);                 // Session'ı listeden siler (socket'i kapatır)
session_t *session_find(int id);             // Session'ı ID'sine göre bulur
int session_get_all(session_t **list, int *count);
void session_update_status(int id, session_status_t status);

/*
 * session_touch:
 *   Belirtilen oturumun last_activity (son işlem/etkileşim) zamanını
 *   mgr.lock koruması altında atomik olarak time(NULL) ile yeniler.
 */
void session_touch(int id);
void session_touch_session(session_t *sess);

/*
 * session_get_status:
 *   Oturumun anlık durumunu (DEAD, IDLE, ACTIVE) mgr.lock koruması altında
 *   okuyarak veri yarışlarını (race condition) engeller.
 */
session_status_t session_get_status(session_t *sess);

/*
 * ── V2-1.4.1: Referans Sayacı ve Bellek Yaşam Döngüsü API'si ──
 *
 * session_acquire:
 *   ID'ye göre oturumu bulur ve referans sayacını (ref_count) 1 artırarak
 *   güvenle döndürür. Oturum üzerinde işlem yapılırken başka bir thread'in
 *   session_remove ile belleği serbest bırakmasını (use-after-free) engeller.
 */
session_t *session_acquire(int id);

/*
 * session_retain:
 *   Eldeki geçerli oturum işaretçisinin referans sayacını 1 artırır.
 */
void session_retain(session_t *sess);

/*
 * session_release:
 *   Oturum referans sayacını 1 azaltır. Sayac 0'a ulaştığında oturumun
 *   tüm kilitleri (mutex/cond) yok edilir ve belleği (free) serbest bırakılır.
 */
void session_release(session_t *sess);

void session_manager_stop_all(void);          // Tüm session'lara dur sinyali gönderir ve soketleri kapatır
void session_manager_cleanup(void);           // Tüm session'ları kapatır ve belleği temizler

#endif