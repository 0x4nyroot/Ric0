/*
 * Session Yönetimi İmplementasyonu
 * session.c
 *
 * Tüm bağlantılı istemcilerin oturum kayıtlarını tutar, ekler ve siler.
 * Thread-safe (mutex korumalı) olarak tasarlanmıştır.
 */

#include "../../include/session.h"
#include "../../include/config.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>


/* Global oturum yöneticisi (Sadece bu dosyadan erişilebilir) */
static session_manager_t mgr;

void session_manager_init(int max_clients) {
    mgr.max_session = max_clients;
    mgr.session_count = 0;
    mgr.next_id = 1;
    // calloc: hem bellek ayırır hem de içini sıfırlarla (NULL pointer'lar) doldurur.

     mgr.sessions = (session_t **)calloc(max_clients, sizeof(session_t *));

    pthread_mutex_init(&mgr.lock, NULL);
    LOG_INFO("Session manager initialized (Max capacity: %d)", max_clients);
}

/* 
 * Yeni bir client bağlandığında bu fonksiyon çalışır.
 * Boş bir yer bulur, ID atar ve yeni session'ı listeye ekler.
 */

session_t *session_create(net_conn_t *conn) {
    pthread_mutex_lock(&mgr.lock);  // Listeye dokunmadan önce kapıyı kilitle

    // Kapasite dolmuş mu kontrol et
    if (mgr.session_count >= mgr.max_session) {
        LOG_WARN("Cannot create session: Max capacity reached!");
        pthread_mutex_unlock(&mgr.lock);
        return NULL;
    }
    
    session_t *new_session = (session_t *)calloc(1, sizeof(session_t));
    if (!new_session) {
        pthread_mutex_unlock(&mgr.lock);
        return NULL;
    }

    // Bilgileri doldur
    new_session->id = mgr.next_id++;
    new_session->socket_fd = conn->socket_fd;
    strncpy(new_session->remote_ip, conn->remote_ip, sizeof(new_session->remote_ip) - 1);
    new_session->remote_port = conn->remote_port;
    new_session->status = SESSION_IDLE; // İlk bağlantıda beklemede
    new_session->connected_at = time(NULL);
    new_session->last_activity = time(NULL);
    new_session->ref_count = 1; /* Başlangıç referansı: Oturum yöneticisi (mgr.sessions) */
    new_session->cmd_pending = 0;
    new_session->response_ready = 0;
    pthread_mutex_init(&new_session->cmd_lock, NULL);
    pthread_cond_init(&new_session->cmd_ready, NULL);
    pthread_mutex_init(&new_session->resp_lock, NULL);
    pthread_cond_init(&new_session->resp_done, NULL);

    // Dizideki ilk boş slota yerleştir
    for (int i = 0; i < mgr.max_session; i++) {
        if (mgr.sessions[i] == NULL) {
            mgr.sessions[i] = new_session;
            mgr.session_count++;
            break;
        }
    }
    
    pthread_mutex_unlock(&mgr.lock); // İşim bitti, kilidi aç
    LOG_INFO("Session #%d created for IP: %s", new_session->id, new_session->remote_ip);
    return new_session;
}

/*
 * session_destroy_internal — Oturumun tüm mutex ve koşul değişkenlerini temizler
 * ve belleğini serbest bırakır. SADECE ref_count <= 0 olduğunda çağrılır.
 */
static void session_destroy_internal(session_t *sess)
{
    if (!sess) return;
    CLOSE_SOCKET(sess->socket_fd);
    pthread_mutex_destroy(&sess->cmd_lock);
    pthread_cond_destroy(&sess->cmd_ready);
    pthread_mutex_destroy(&sess->resp_lock);
    pthread_cond_destroy(&sess->resp_done);
    /* Oturuma ait RSA anahtar çiftini serbest bırak (Memory Leak önlemi) */
    crypto_ctx_cleanup(&sess->crypto);
    free(sess);
}

/*
 * ID'sini bildiğimiz bir session'ı listeden bulup getirir.
 */

session_t *session_find(int id) {
    pthread_mutex_lock(&mgr.lock);
    session_t *found = NULL; 


    // Tüm listede dön
     for (int i = 0; i < mgr.max_session; i++) {
        if (mgr.sessions[i] != NULL && mgr.sessions[i]->id == id) {
            found = mgr.sessions[i];
            break;
        }
    }
    pthread_mutex_unlock(&mgr.lock);
    return found;
}

/*
 * session_acquire:
 *   ID'ye göre oturumu bulur ve ref_count değerini mgr.lock koruması altında
 *   1 artırır. Böylece çağıran thread elindeki işaretçiyi kullanırken, başka bir
 *   thread (örneğin kopan bağlantı işleyicisi) session_remove çağırsa dahi
 *   işaret edilen bellek yok edilmez (Use-After-Free ve Dangling Pointer önlenir).
 */
session_t *session_acquire(int id) {
    pthread_mutex_lock(&mgr.lock);
    session_t *found = NULL;

    for (int i = 0; i < mgr.max_session; i++) {
        if (mgr.sessions[i] != NULL && mgr.sessions[i]->id == id) {
            found = mgr.sessions[i];
            found->ref_count++;
            break;
        }
    }

    pthread_mutex_unlock(&mgr.lock);
    return found;
}

/*
 * session_retain:
 *   Mevcut oturum işaretçisinin kullanım referansını 1 artırır.
 */
void session_retain(session_t *sess) {
    if (!sess) return;
    pthread_mutex_lock(&mgr.lock);
    sess->ref_count++;
    pthread_mutex_unlock(&mgr.lock);
}

/*
 * session_release:
 *   Oturum kullanımını tamamlayan thread referans sayacını 1 azaltır.
 *   Eğer referans sayacı 0'a düşmüşse (yani hem yöneticiden silinmiş hem de
 *   hiçbir thread tarafından kullanılmıyorsa), mutex/cond değişkenleri yok edilir
 *   ve bellek işletim sistemine güvenle iade edilir.
 */
void session_release(session_t *sess) {
    if (!sess) return;
    pthread_mutex_lock(&mgr.lock);
    sess->ref_count--;
    if (sess->ref_count <= 0) {
        /* Oturum hâlâ dizide asılı kaldıysa oradan da düşür */
        for (int i = 0; i < mgr.max_session; i++) {
            if (mgr.sessions[i] == sess) {
                mgr.sessions[i] = NULL;
                mgr.session_count--;
                break;
            }
        }
        session_destroy_internal(sess);
    }
    pthread_mutex_unlock(&mgr.lock);
}

/*
 * Bağlantı kopunca veya biz atınca session'ı temizler.
 * Referans sayacı mantığı: Eğer başka bir thread (örneğin konsol)
 * oturumu kullanıyorsa hemen free edilmez, use-after-free engellenir.
 */
void session_remove(int id) {
    /* Deadlock koruması: mgr.lock için maksimum 3 saniye bekle */
    if (mutex_timedlock_sec(&mgr.lock, 3) != 0) {
        LOG_WARN("session_remove: Timed out waiting for mgr.lock on session #%d!", id);
        return;
    }
    
     for (int i = 0; i < mgr.max_session; i++) {
        if (mgr.sessions[i] != NULL && mgr.sessions[i]->id == id) {
            session_t *sess = mgr.sessions[i];
            
            // Soketi kapat ve durumu DEAD yap
            CLOSE_SOCKET(sess->socket_fd);
            sess->status = SESSION_DEAD;

            // Listeden çıkar
            mgr.sessions[i] = NULL;
            mgr.session_count--;

            LOG_INFO("Session #%d removed from active list.", id);

            // Yönetici referansını düşür; kimse tutmuyorsa bellek serbest kalır
            sess->ref_count--;
            if (sess->ref_count <= 0) {
                session_destroy_internal(sess);
            }
            break;
        }
    }
    
    pthread_mutex_unlock(&mgr.lock);
}

/*
 * session_get_all:
 * 
 * Bilgisayar Mühendisliği Notu (Concurrency & Thread-Safety):
 * Birden fazla worker thread eşzamanlı olarak yeni istemciler kabul ederken
 * ya da kopan bağlantıları temizlerken, global 'mgr' yapısındaki 'sessions' dizisi
 * race condition (yarış durumu) tehlikesi altındadır.
 * 
 * Bu yüzden diziyi okumadan önce mutlaka 'mgr.lock' mutex'i kilitlenir.
 * Dizi içindeki NULL olmayan aktif oturum işaretçileri, çağırıcının sağladığı
 * 'list' dizisine kopyalanır ve toplam adet '*count' değişkenine yazılır.
 * Fonksiyon doğrudan iç dizinin adresini dönmek yerine işaretçileri kopyalayarak
 * hem kapsüllemeyi (encapsulation) korur hem de çağırıcının bellek yönetimi
 * sorumluluğunu açık ve temiz tutar.
 */
int session_get_all(session_t **list, int *count) {
    if (!list || !count) {
        return -1;
    }

    pthread_mutex_lock(&mgr.lock);

    int idx = 0;
    for (int i = 0; i < mgr.max_session; i++) {
        if (mgr.sessions[i] != NULL) {
            list[idx++] = mgr.sessions[i];
        }
    }
    *count = idx;

    pthread_mutex_unlock(&mgr.lock);
    return 0;
}

/*
 * session_update_status:
 * 
 * Bilgisayar Mühendisliği Notu (State Machine & Deadlock Prevention):
 * İstemci bağlantısının yaşam döngüsünde durumlar (SESSION_IDLE, SESSION_ACTIVE,
 * SESSION_DEAD) son derece kritiktir.
 * 
 * Neden session_find() çağrılmadı da döngü içinde arandı?
 * 'session_find()' fonksiyonu kendi içinde 'pthread_mutex_lock(&mgr.lock)' çağırır.
 * Eğer biz burada önce lock alıp sonra session_find() çağırsaydık ya da
 * recursive olmayan standart bir POSIX mutex ile iç içe kilit alsaydık DEADLOCK
 * (ölümcül kilitlenme) meydana gelirdi. Bu sebeple aynı kilit altında tek döngüde
 * oturum bulunur, status ve last_activity zaman damgası atomik olarak güncellenir.
 */
void session_update_status(int id, session_status_t status) {
    pthread_mutex_lock(&mgr.lock);

    for (int i = 0; i < mgr.max_session; i++) {
        if (mgr.sessions[i] != NULL && mgr.sessions[i]->id == id) {
            mgr.sessions[i]->status = status;
            mgr.sessions[i]->last_activity = time(NULL);
            LOG_DEBUG("Session #%d status updated to %d (activity refreshed)", id, (int)status);
            break;
        }
    }

    pthread_mutex_unlock(&mgr.lock);
}

/*
 * session_touch:
 *   Belirtilen oturumun last_activity zamanını mgr.lock koruması altında günceller.
 */
void session_touch(int id) {
    pthread_mutex_lock(&mgr.lock);
    for (int i = 0; i < mgr.max_session; i++) {
        if (mgr.sessions[i] != NULL && mgr.sessions[i]->id == id) {
            mgr.sessions[i]->last_activity = time(NULL);
            break;
        }
    }
    pthread_mutex_unlock(&mgr.lock);
}

/*
 * session_touch_session:
 *   İşaretçisi bilinen oturumun aktivite zamanını thread-safe şekilde yeniler.
 */
void session_touch_session(session_t *sess) {
    if (!sess) return;
    pthread_mutex_lock(&mgr.lock);
    sess->last_activity = time(NULL);
    pthread_mutex_unlock(&mgr.lock);
}

/*
 * session_get_status:
 *   Oturum durumunu mgr.lock koruması altında okur.
 */
session_status_t session_get_status(session_t *sess) {
    if (!sess) return SESSION_DEAD;
    pthread_mutex_lock(&mgr.lock);
    session_status_t st = sess->status;
    pthread_mutex_unlock(&mgr.lock);
    return st;
}

/*
 * session_manager_stop_all:
 *   Sunucu kapanırken tüm aktif oturumları SESSION_DEAD durumuna getirir,
 *   soketlerini kapatır ve bekleyen worker thread'leri uyandırmak için
 *   cmd_ready ve resp_done condition variable'larına broadcast sinyali gönderir.
 */
void session_manager_stop_all(void) {
    /* Deadlock koruması: mgr.lock için maksimum 3 saniye bekle */
    if (mutex_timedlock_sec(&mgr.lock, 3) != 0) {
        LOG_WARN("session_manager_stop_all: Timed out waiting for mgr.lock!");
        return;
    }

    for (int i = 0; i < mgr.max_session; i++) {
        if (mgr.sessions[i] != NULL) {
            session_t *s = mgr.sessions[i];
            s->status = SESSION_DEAD;
            CLOSE_SOCKET(s->socket_fd);

            /* cmd_lock için timeout korumalı kilit */
            if (mutex_timedlock_sec(&s->cmd_lock, 2) == 0) {
                s->cmd_pending = 1;
                strncpy(s->cmd_buffer, "__KILL__", sizeof(s->cmd_buffer) - 1);
                pthread_cond_broadcast(&s->cmd_ready);
                pthread_mutex_unlock(&s->cmd_lock);
            } else {
                LOG_WARN("Session #%d: cmd_lock timed out during stop_all broadcast.", s->id);
            }

            /* resp_lock için timeout korumalı kilit */
            if (mutex_timedlock_sec(&s->resp_lock, 2) == 0) {
                pthread_cond_broadcast(&s->resp_done);
                pthread_mutex_unlock(&s->resp_lock);
            } else {
                LOG_WARN("Session #%d: resp_lock timed out during stop_all broadcast.", s->id);
            }
        }
    }
    pthread_mutex_unlock(&mgr.lock);
}

/*
 * Sunucu kapatılırken herkesi dışarı atıp dükkanı kapatır.
 */
void session_manager_cleanup(void) {
    /* Deadlock koruması: mgr.lock için maksimum 3 saniye bekle */
    if (mutex_timedlock_sec(&mgr.lock, 3) != 0) {
        LOG_WARN("session_manager_cleanup: Timed out waiting for mgr.lock! Forcing teardown.");
    }
    
    for (int i = 0; i < mgr.max_session; i++) {
        if (mgr.sessions[i] != NULL) {
            session_t *sess = mgr.sessions[i];
            mgr.sessions[i] = NULL;
            CLOSE_SOCKET(sess->socket_fd);
            sess->status = SESSION_DEAD;
            sess->ref_count--;
            if (sess->ref_count <= 0) {
                session_destroy_internal(sess);
            }
        }
    }
    mgr.session_count = 0;
    
    free(mgr.sessions);
    mgr.sessions = NULL;
    pthread_mutex_unlock(&mgr.lock);
    
    pthread_mutex_destroy(&mgr.lock);
    LOG_INFO("Session manager cleaned up.");
}