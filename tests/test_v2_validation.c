/*
 * V2-1.5 — Testler & Doğrulama
 * test_v2_validation.c
 *
 * Kapsam:
 *   V2-1.5.1: Çoklu bağlantı testi
 *   V2-1.5.2: Session geçiş testi
 *   V2-1.5.3: Session kill testi
 *   V2-1.5.4: Broadcast testi
 */

#include "../include/session.h"
#include "../include/config.h"
#include "../include/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <assert.h>

#define CLR_GREEN "\033[1;32m"
#define CLR_RED   "\033[1;31m"
#define CLR_CYAN  "\033[1;36m"
#define CLR_RESET "\033[0m"

static int g_passed = 0;
static int g_failed = 0;

#define TEST_ASSERT(cond, msg) \
    do { \
        if (cond) { \
            printf("  " CLR_GREEN "✓ PASS" CLR_RESET ": %s\n", msg); \
            g_passed++; \
        } else { \
            printf("  " CLR_RED "✗ FAIL" CLR_RESET ": %s (Line %d)\n", msg, __LINE__); \
            g_failed++; \
        } \
    } while(0)


/* ── V2-1.5.1: Çoklu Bağlantı Testi ── */
static void test_multi_connection(void)
{
    printf("\n  📡 V2-1.5.1: Çoklu Bağlantı\n");

    session_manager_init(MAX_CLIENTS);

    /* 5 farklı istemci simüle et */
    const int NUM_CLIENTS = 5;
    session_t *sessions[5];
    int used_ids[5];

    for (int i = 0; i < NUM_CLIENTS; i++) {
        net_conn_t conn;
        memset(&conn, 0, sizeof(conn));
        conn.socket_fd = 200 + i;
        snprintf(conn.remote_ip, sizeof(conn.remote_ip), "192.168.1.%d", 10 + i);
        conn.remote_port = 5000 + i;

        sessions[i] = session_create(&conn);
    }

    /* 1) Her biri NULL değil mi? */
    int all_created = 1;
    for (int i = 0; i < NUM_CLIENTS; i++) {
        if (sessions[i] == NULL) { all_created = 0; break; }
    }
    TEST_ASSERT(all_created, "5 istemci aynı anda session aldı (NULL yok)");

    /* 2) Her birinin ID'si benzersiz mi? */
    int ids_unique = 1;
    for (int i = 0; i < NUM_CLIENTS; i++) {
        used_ids[i] = sessions[i]->id;
        for (int j = 0; j < i; j++) {
            if (used_ids[j] == used_ids[i]) { ids_unique = 0; break; }
        }
    }
    TEST_ASSERT(ids_unique, "Tüm session ID'leri benzersiz");

    /* 3) IP adresleri doğru atanmış mı? */
    char expected_ip[64];
    int ips_correct = 1;
    for (int i = 0; i < NUM_CLIENTS; i++) {
        snprintf(expected_ip, sizeof(expected_ip), "192.168.1.%d", 10 + i);
        if (strcmp(sessions[i]->remote_ip, expected_ip) != 0) {
            ips_correct = 0; break;
        }
    }
    TEST_ASSERT(ips_correct, "Tüm session'ların IP adresleri doğru");

    /* 4) session_get_all ile listeleme */
    session_t *list[MAX_CLIENTS];
    int count = 0;
    session_get_all(list, &count);
    TEST_ASSERT(count == NUM_CLIENTS, "session_get_all: 5 aktif session listelendi");

    session_manager_cleanup();
}

/* ── V2-1.5.2: Session Geçiş Testi ── */
static void test_session_switch(void)
{
    printf("\n  🔀 V2-1.5.2: Session Geçiş\n");

    session_manager_init(10);

    /* 3 session oluştur */
    net_conn_t c1 = {0}, c2 = {0}, c3 = {0};
    c1.socket_fd = 300; strncpy(c1.remote_ip, "10.0.0.1", sizeof(c1.remote_ip)-1);
    c2.socket_fd = 301; strncpy(c2.remote_ip, "10.0.0.2", sizeof(c2.remote_ip)-1);
    c3.socket_fd = 302; strncpy(c3.remote_ip, "10.0.0.3", sizeof(c3.remote_ip)-1);

    session_t *s1 = session_create(&c1);
    session_t *s2 = session_create(&c2);
    session_t *s3 = session_create(&c3);
    assert(s1 && s2 && s3);

    /* Operatör "use 1" simülasyonu: s1'e komut gönder */
    pthread_mutex_lock(&s1->cmd_lock);
    strncpy(s1->cmd_buffer, "whoami", sizeof(s1->cmd_buffer)-1);
    s1->cmd_pending = 1;
    pthread_cond_signal(&s1->cmd_ready);
    pthread_mutex_unlock(&s1->cmd_lock);

    /* Worker simülasyonu: s1 cevap verir */
    pthread_mutex_lock(&s1->resp_lock);
    snprintf(s1->response_buffer, sizeof(s1->response_buffer), "root");
    s1->response_ready = 1;
    pthread_cond_signal(&s1->resp_done);
    pthread_mutex_unlock(&s1->resp_lock);

    /* Operatör "use 2" simülasyonu: s2'ye farklı komut gönder */
    pthread_mutex_lock(&s2->cmd_lock);
    strncpy(s2->cmd_buffer, "hostname", sizeof(s2->cmd_buffer)-1);
    s2->cmd_pending = 1;
    pthread_cond_signal(&s2->cmd_ready);
    pthread_mutex_unlock(&s2->cmd_lock);

    /* Worker simülasyonu: s2 cevap verir */
    pthread_mutex_lock(&s2->resp_lock);
    snprintf(s2->response_buffer, sizeof(s2->response_buffer), "target-server");
    s2->response_ready = 1;
    pthread_cond_signal(&s2->resp_done);
    pthread_mutex_unlock(&s2->resp_lock);

    /* Doğrulamalar */
    TEST_ASSERT(strcmp(s1->response_buffer, "root") == 0,
                "use 1 → whoami: Doğru cevap 'root'");
    TEST_ASSERT(strcmp(s2->response_buffer, "target-server") == 0,
                "use 2 → hostname: Doğru cevap 'target-server'");
    TEST_ASSERT(strcmp(s1->response_buffer, s2->response_buffer) != 0,
                "Session'lar arası cevaplar farklı (izolasyon sağlandı)");

    /* s3'e hiç komut gönderilmedi — cmd_pending hâlâ 0 olmalı */
    TEST_ASSERT(s3->cmd_pending == 0,
                "Kullanılmayan session'a komut sızmadı (cmd_pending=0)");

    session_manager_cleanup();
}

/* ── V2-1.5.3: Session Kill Testi ── */
static void test_session_kill(void)
{
    printf("\n  💀 V2-1.5.3: Session Kill\n");

    session_manager_init(10);

    /* 3 session oluştur */
    net_conn_t c1 = {0}, c2 = {0}, c3 = {0};
    c1.socket_fd = 400; strncpy(c1.remote_ip, "172.16.0.1", sizeof(c1.remote_ip)-1);
    c2.socket_fd = 401; strncpy(c2.remote_ip, "172.16.0.2", sizeof(c2.remote_ip)-1);
    c3.socket_fd = 402; strncpy(c3.remote_ip, "172.16.0.3", sizeof(c3.remote_ip)-1);

    session_t *s1 = session_create(&c1);
    session_t *s2 = session_create(&c2);
    session_t *s3 = session_create(&c3);
    assert(s1 && s2 && s3);

    int s2_id = s2->id;

    /* kill 2 simülasyonu */
    session_remove(s2_id);

    /* 1) Listeden düştü mü? */
    TEST_ASSERT(session_find(s2_id) == NULL,
                "kill sonrası session_find(2) == NULL (listeden silindi)");

    /* 2) Aktif session sayısı 2'ye düştü mü? */
    session_t *list[10];
    int count = 0;
    session_get_all(list, &count);
    TEST_ASSERT(count == 2, "kill sonrası aktif session sayısı 3→2");

    /* 3) Kalan session'lar doğru mu? */
    int remaining_ok = 0;
    if (count == 2) {
        remaining_ok = (list[0]->id == s1->id && list[1]->id == s3->id);
    }
    TEST_ASSERT(remaining_ok, "Kalan session'lar: #1 ve #3 (ortadaki silindi)");

    /* 4) Silinen session'ın durumu DEAD mi? (refcount ile erişim) */
    TEST_ASSERT(s2->status == SESSION_DEAD,
                "Silinen session'ın durumu SESSION_DEAD");

    session_manager_cleanup();
}
/* ── V2-1.5.4: Broadcast Testi ── */
static void test_broadcast(void)
{
    printf("\n  📢 V2-1.5.4: Broadcast\n");

    session_manager_init(10);

    /* 3 session oluştur */
    net_conn_t c1 = {0}, c2 = {0}, c3 = {0};
    c1.socket_fd = 500; strncpy(c1.remote_ip, "10.10.0.1", sizeof(c1.remote_ip)-1);
    c2.socket_fd = 501; strncpy(c2.remote_ip, "10.10.0.2", sizeof(c2.remote_ip)-1);
    c3.socket_fd = 502; strncpy(c3.remote_ip, "10.10.0.3", sizeof(c3.remote_ip)-1);

    session_t *s1 = session_create(&c1);
    session_t *s2 = session_create(&c2);
    session_t *s3 = session_create(&c3);
    assert(s1 && s2 && s3);

    /* broadcast whoami simülasyonu: tüm session'lara aynı komutu yaz */
    session_t *all[10];
    int count = 0;
    session_get_all(all, &count);

    for (int i = 0; i < count; i++) {
        pthread_mutex_lock(&all[i]->cmd_lock);
        strncpy(all[i]->cmd_buffer, "whoami", sizeof(all[i]->cmd_buffer)-1);
        all[i]->cmd_pending = 1;
        pthread_cond_signal(&all[i]->cmd_ready);
        pthread_mutex_unlock(&all[i]->cmd_lock);
    }

    /* 1) Tüm session'lara komut ulaştı mı? */
    TEST_ASSERT(s1->cmd_pending == 1 && s2->cmd_pending == 1 && s3->cmd_pending == 1,
                "Broadcast: 3/3 session'a komut iletildi (cmd_pending=1)");

    TEST_ASSERT(strcmp(s1->cmd_buffer, "whoami") == 0 &&
                strcmp(s2->cmd_buffer, "whoami") == 0 &&
                strcmp(s3->cmd_buffer, "whoami") == 0,
                "Broadcast: Tüm cmd_buffer'lar 'whoami' içeriyor");

    /* Worker simülasyonu: her session farklı cevap verir */
    const char *responses[] = {"root", "www-data", "admin"};
    session_t *sess_arr[] = {s1, s2, s3};

    for (int i = 0; i < 3; i++) {
        pthread_mutex_lock(&sess_arr[i]->cmd_lock);
        sess_arr[i]->cmd_pending = 0;
        pthread_mutex_unlock(&sess_arr[i]->cmd_lock);

        pthread_mutex_lock(&sess_arr[i]->resp_lock);
        snprintf(sess_arr[i]->response_buffer, sizeof(sess_arr[i]->response_buffer),
                 "%s", responses[i]);
        sess_arr[i]->response_ready = 1;
        pthread_cond_signal(&sess_arr[i]->resp_done);
        pthread_mutex_unlock(&sess_arr[i]->resp_lock);
    }

    /* 2) Her session'dan cevap geldi mi? */
    TEST_ASSERT(s1->response_ready && s2->response_ready && s3->response_ready,
                "Broadcast: 3/3 session'dan cevap hazır (response_ready=1)");

    /* 3) Cevaplar birbirinden farklı mı? */
    int all_different = (strcmp(s1->response_buffer, s2->response_buffer) != 0) &&
                        (strcmp(s2->response_buffer, s3->response_buffer) != 0) &&
                        (strcmp(s1->response_buffer, s3->response_buffer) != 0);
    TEST_ASSERT(all_different, "Broadcast: Her session farklı cevap döndü (izolasyon OK)");

    session_manager_cleanup();
}


int main(void)
{
    log_init();

    printf("\n" CLR_CYAN "🧪 V2-1.5 — Testler & Doğrulama" CLR_RESET "\n");
    printf("─────────────────────────────────────────────\n");

    test_multi_connection();
    test_session_switch();
    test_session_kill();
    test_broadcast();
    printf("─────────────────────────────────────────────\n");
    printf("Sonuç: %d başarılı, %d hatalı\n\n", g_passed, g_failed);

    log_cleanup();
    return g_failed > 0 ? 1 : 0;
}
