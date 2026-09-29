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