#ifndef SESSION_H
#define SESSION_H

#include "platform.h"
#include "crypto.h"
#include "network.h"
#include <pthread.h>
#include <time.h>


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

/*
 * session_get_all:
 *   Sistemde halihazırda kayıtlı olan aktif oturumların (session) bir listesini
 *   çağırıcıya (caller) kopyalayarak iletir. Operatör konsolunda (Lobby) tüm
 *   bağlı istemcileri listelerken (sessions komutu) kullanılır.
 *
 *   @param list   En az max_session kapasiteli session_t* dizisi işaretçisi
 *   @param count  Döndürülen toplam aktif session adedinin yazılacağı int adresi
 *   @return       0: Başarılı, -1: Hatalı parametre (NULL pointer)
 */
int session_get_all(session_t **list, int *count);

/*
 * session_update_status:
 *   Belirtilen ID'ye sahip oturumun çalışma durumunu (DEAD, IDLE, ACTIVE) günceller.
 *   Aynı zamanda oturumun last_activity (son işlem/etkileşim) zamanını time(NULL) ile yeniler.
 *
 *   @param id      Güncellenmek istenen oturumun benzersiz ID'si
 *   @param status  Atanacak yeni durum (session_status_t)
 */
void session_update_status(int id, session_status_t status);

void session_manager_stop_all(void);          // Tüm session'lara dur sinyali gönderir ve soketleri kapatır
void session_manager_cleanup(void);           // Tüm session'ları kapatır ve belleği temizler

#endif