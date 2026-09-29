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
session_t *session_create(net_conn_t *conn);   //Yeni session oluşturur
void session_remove(int id);                 // Session'ı listeden siler (socket'i kapatır)
session_t *session_find(int id);             // Session'ı ID'sine göre bulur
void session_manager_cleanup(void);           // Tüm session'ları temizler

#endif