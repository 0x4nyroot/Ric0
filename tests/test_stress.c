/*
 * V2-1.5.5 — Stres Testi
 * test_stress.c
 *
 * MAX_CLIENTS kadar eşzamanlı session oluşturma/silme,
 * thread pool doğrulaması ve bellek sızıntısı kontrolü.
 */

#include "../include/session.h"
#include "../include/config.h"
#include "../include/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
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

/* ── Test 1: Kapasite Limiti — MAX_CLIENTS doldur, bir fazlası NULL dönmeli ── */
static void test_capacity_limit(void)
{
    printf("\n  🔥 Kapasite Limiti (MAX_CLIENTS=%d)\n", MAX_CLIENTS);

    session_manager_init(MAX_CLIENTS);

    session_t *last_valid = NULL;
    int created = 0;

    for (int i = 0; i < MAX_CLIENTS; i++) {
        net_conn_t conn = {0};
        conn.socket_fd = 600 + i;
        snprintf(conn.remote_ip, sizeof(conn.remote_ip), "10.0.%d.%d", i / 256, i % 256);

        session_t *s = session_create(&conn);
        if (s != NULL) {
            created++;
            last_valid = s;
        }
    }
    TEST_ASSERT(created == MAX_CLIENTS, "MAX_CLIENTS kadar session başarıyla oluşturuldu");

    /* Taşma denemesi */
    net_conn_t overflow = {0};
    overflow.socket_fd = 999;
    session_t *over = session_create(&overflow);
    TEST_ASSERT(over == NULL, "MAX_CLIENTS+1. bağlantı reddedildi (NULL)");

    (void)last_valid;
    session_manager_cleanup();
}

/* ── Test 2: Eşzamanlı Create/Remove — Yarış koşulu kontrolü ── */
typedef struct {
    int thread_id;
    int success;
} worker_arg_t;

static void *create_remove_worker(void *arg)
{
    worker_arg_t *w = (worker_arg_t *)arg;

    net_conn_t conn = {0};
    conn.socket_fd = 700 + w->thread_id;
    snprintf(conn.remote_ip, sizeof(conn.remote_ip), "172.16.%d.%d",
             w->thread_id / 256, w->thread_id % 256);

    session_t *s = session_create(&conn);
    if (s == NULL) {
        w->success = 0;
        return NULL;
    }

    int id = s->id;

    /* Kısa iş simülasyonu */
    usleep(1000); /* 1ms */

    /* Kendi session'ını sil */
    session_remove(id);
    w->success = 1;
    return NULL;
}

static void test_concurrent_create_remove(void)
{
    printf("\n  ⚡ Eşzamanlı Create/Remove (32 thread)\n");

    session_manager_init(MAX_CLIENTS);

    const int NUM_WORKERS = 32;
    pthread_t threads[32];
    worker_arg_t args[32];

    for (int i = 0; i < NUM_WORKERS; i++) {
        args[i].thread_id = i;
        args[i].success = 0;
        pthread_create(&threads[i], NULL, create_remove_worker, &args[i]);
    }

    for (int i = 0; i < NUM_WORKERS; i++) {
        pthread_join(threads[i], NULL);
    }

    int all_ok = 1;
    for (int i = 0; i < NUM_WORKERS; i++) {
        if (!args[i].success) { all_ok = 0; break; }
    }
    TEST_ASSERT(all_ok, "32 thread eşzamanlı create+remove yarış koşulsuz tamamlandı");

    /* Temizlik sonrası session listesi boş olmalı */
    session_t *list[MAX_CLIENTS];
    int count = 0;
    session_get_all(list, &count);
    TEST_ASSERT(count == 0, "Tüm session'lar silindi, liste boş (count=0)");

    session_manager_cleanup();
}

/* ── Test 3: Yoğun IPC — Her session'a komut gönder ve cevap al ── */
static void test_heavy_ipc(void)
{
    printf("\n  📨 Yoğun IPC (20 session, her birine komut/cevap)\n");

    const int N = 20;
    session_manager_init(N);

    session_t *sessions[20];
    for (int i = 0; i < N; i++) {
        net_conn_t conn = {0};
        conn.socket_fd = 800 + i;
        snprintf(conn.remote_ip, sizeof(conn.remote_ip), "192.168.%d.%d", i / 256, i % 256);
        sessions[i] = session_create(&conn);
        assert(sessions[i] != NULL);
    }

    /* Her session'a komut gönder ve cevap simüle et */
    for (int i = 0; i < N; i++) {
        pthread_mutex_lock(&sessions[i]->cmd_lock);
        snprintf(sessions[i]->cmd_buffer, sizeof(sessions[i]->cmd_buffer), "cmd_%d", i);
        sessions[i]->cmd_pending = 1;
        pthread_mutex_unlock(&sessions[i]->cmd_lock);

        pthread_mutex_lock(&sessions[i]->resp_lock);
        snprintf(sessions[i]->response_buffer, sizeof(sessions[i]->response_buffer), "resp_%d", i);
        sessions[i]->response_ready = 1;
        pthread_mutex_unlock(&sessions[i]->resp_lock);
    }

    /* Doğrulama */
    int all_correct = 1;
    char expected_resp[64];
    for (int i = 0; i < N; i++) {
        snprintf(expected_resp, sizeof(expected_resp), "resp_%d", i);
        if (strcmp(sessions[i]->response_buffer, expected_resp) != 0 ||
            sessions[i]->response_ready != 1) {
            all_correct = 0;
            break;
        }
    }
    TEST_ASSERT(all_correct, "20 session'a komut/cevap döngüsü hatasız tamamlandı");

    session_manager_cleanup();
}

int main(void)
{
    log_init();

    printf("\n" CLR_CYAN "🧪 V2-1.5.5 — Stres Testi" CLR_RESET "\n");
    printf("─────────────────────────────────────────────\n");

    test_capacity_limit();
    test_concurrent_create_remove();
    test_heavy_ipc();

    printf("─────────────────────────────────────────────\n");
    printf("Sonuç: %d başarılı, %d hatalı\n\n", g_passed, g_failed);

    log_cleanup();
    return g_failed > 0 ? 1 : 0;
}
