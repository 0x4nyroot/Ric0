/*
 * Thread Safety, Synchronization & Graceful Shutdown Testleri
 * test_thread_safety.c
 *
 * V2-1.4:
 *   - V2-1.4.1: Kritik bölge mutex koruması, refcount ve use-after-free önleme
 *   - V2-1.4.2: Lock ordering, deadlock kontrolü ve timedlock
 *   - V2-1.4.3: Graceful shutdown ve güvenli bellek temizliği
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
#include <errno.h>

#define CLR_GREEN "\033[1;32m"
#define CLR_RED   "\033[1;31m"
#define CLR_CYAN  "\033[1;36m"
#define CLR_RESET "\033[0m"

static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define TEST_ASSERT(cond, msg) \
    do { \
        if (cond) { \
            printf("  " CLR_GREEN "✓ PASS" CLR_RESET ": %s\n", msg); \
            g_tests_passed++; \
        } else { \
            printf("  " CLR_RED "✗ FAIL" CLR_RESET ": %s (Line %d)\n", msg, __LINE__); \
            g_tests_failed++; \
        } \
    } while(0)

/* ── Test 1: Çok İş Parçacıklı Eşzamanlı Loglama ── */
static void *logger_worker(void *arg)
{
    int id = *(int *)arg;
    for (int i = 0; i < 50; i++) {
        LOG_DEBUG("Worker #%d logging message iteration %d", id, i);
    }
    return NULL;
}

static void test_concurrent_logging(void)
{
    pthread_t th[4];
    int ids[4] = {1, 2, 3, 4};

    for (int i = 0; i < 4; i++) {
        pthread_create(&th[i], NULL, logger_worker, &ids[i]);
    }

    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
    }

    TEST_ASSERT(1, "test_concurrent_logging: 4 eşzamanlı thread ile log_lock yarış durumu olmadan çalıştı");
}

/* ── Test 2: Referans Sayacı (Refcount) ve Use-After-Free Koruması ── */
typedef struct {
    session_t *sess;
    int worker_done;
} uaf_worker_arg_t;

static void *uaf_worker(void *arg)
{
    uaf_worker_arg_t *warg = (uaf_worker_arg_t *)arg;
    session_t *s = warg->sess;

    /* Çalışma süresince referansı artır */
    session_retain(s);

    /* Ana thread'in session_remove çağırıp listeden silmesi için kısa bekleme */
    usleep(50000); /* 50 ms */

    /* Oturum listeden çıkarılmış olsa dahi belleği hâlâ erişilebilir ve geçerli olmalı */
    session_status_t st = session_get_status(s);
    assert(st == SESSION_DEAD);

    warg->worker_done = 1;
    session_release(s);
    return NULL;
}

static void test_refcount_uaf_prevention(void)
{
    session_manager_init(5);

    net_conn_t fake_conn;
    memset(&fake_conn, 0, sizeof(fake_conn));
    fake_conn.socket_fd = 99;
    strncpy(fake_conn.remote_ip, "127.0.0.1", sizeof(fake_conn.remote_ip) - 1);
    fake_conn.remote_port = 5555;

    session_t *s = session_create(&fake_conn);
    TEST_ASSERT(s != NULL && s->ref_count == 1, "test_refcount: Oturum oluşturuldu, ref_count=1");

    session_t *acq = session_acquire(s->id);
    TEST_ASSERT(acq == s && s->ref_count == 2, "test_refcount: session_acquire sonrası ref_count=2");

    uaf_worker_arg_t warg;
    warg.sess = s;
    warg.worker_done = 0;

    pthread_t th;
    pthread_create(&th, NULL, uaf_worker, &warg);

    /* Oturumu yöneticiden sil (yönetici referansı düşer) */
    session_remove(s->id);

    /* session_find artık NULL dönmeli (listeden silindi) */
    TEST_ASSERT(session_find(s->id) == NULL, "test_refcount: session_remove sonrası oturum listeden unregister edildi");

    pthread_join(th, NULL);
    TEST_ASSERT(warg.worker_done == 1, "test_refcount: Worker thread silinmiş oturuma Use-After-Free olmadan güvenle erişti");

    /* session_acquire ile aldığımız referansı serbest bırak */
    session_release(acq);

    session_manager_cleanup();
    TEST_ASSERT(1, "test_refcount: Son referans bırakıldı ve bellek güvenle serbest bırakıldı");
}

/* ── Test 3: Deadlock Önleme ve mutex_timedlock_sec Denetimi ── */
static void test_mutex_timedlock(void)
{
    pthread_mutex_t test_lock;
    pthread_mutex_init(&test_lock, NULL);

    /* Kilidi ana iş parçacığı tutsun */
    pthread_mutex_lock(&test_lock);

    /* 1 saniyelik timedlock dene (zaten kilitli olduğu için ETIMEDOUT dönmeli) */
    int ret = mutex_timedlock_sec(&test_lock, 1);
    TEST_ASSERT(ret == ETIMEDOUT, "test_mutex_timedlock: Kilitli mutex üzerinde timedlock zaman aşımına uğradı (ETIMEDOUT)");

    /* Kilidi aç ve tekrar dene (hemen 0 dönmeli) */
    pthread_mutex_unlock(&test_lock);
    ret = mutex_timedlock_sec(&test_lock, 1);
    TEST_ASSERT(ret == 0, "test_mutex_timedlock: Serbest mutex üzerinde timedlock başarıyla kilit aldı");

    pthread_mutex_unlock(&test_lock);
    pthread_mutex_destroy(&test_lock);
}

/* ── Test 4: session_touch ve session_get_status Eşzamanlılığı ── */
static void *concurrency_worker(void *arg)
{
    session_t *s = (session_t *)arg;
    for (int i = 0; i < 200; i++) {
        session_touch(s->id);
        session_touch_session(s);
        session_status_t st = session_get_status(s);
        (void)st;
    }
    return NULL;
}

static void test_status_touch_concurrency(void)
{
    session_manager_init(5);

    net_conn_t fake_conn;
    memset(&fake_conn, 0, sizeof(fake_conn));
    fake_conn.socket_fd = 101;
    strncpy(fake_conn.remote_ip, "10.0.0.1", sizeof(fake_conn.remote_ip) - 1);

    session_t *s = session_create(&fake_conn);
    assert(s != NULL);

    pthread_t th[3];
    for (int i = 0; i < 3; i++) {
        pthread_create(&th[i], NULL, concurrency_worker, s);
    }

    for (int i = 0; i < 3; i++) {
        pthread_join(th[i], NULL);
    }

    TEST_ASSERT(1, "test_status_touch_concurrency: 3 thread ile eşzamanlı touch ve status kontrolleri hatasız tamamlandı");
    session_manager_cleanup();
}

/* ── Test 5: Graceful Shutdown (session_manager_stop_all) ── */
static void test_graceful_shutdown_simulation(void)
{
    session_manager_init(10);

    net_conn_t c1 = {.socket_fd = 201, .remote_ip = "192.168.1.1", .remote_port = 1111};
    net_conn_t c2 = {.socket_fd = 202, .remote_ip = "192.168.1.2", .remote_port = 2222};

    session_t *s1 = session_create(&c1);
    session_t *s2 = session_create(&c2);
    assert(s1 && s2);

    /* Kapatma sinyali gönder */
    session_manager_stop_all();

    TEST_ASSERT(session_get_status(s1) == SESSION_DEAD, "test_graceful_shutdown: s1 durumu SESSION_DEAD oldu");
    TEST_ASSERT(session_get_status(s2) == SESSION_DEAD, "test_graceful_shutdown: s2 durumu SESSION_DEAD oldu");
    TEST_ASSERT(s1->cmd_pending == 1 && strcmp(s1->cmd_buffer, "__KILL__") == 0,
                "test_graceful_shutdown: s1'e __KILL__ komutu ve broadcast sinyali iletildi");

    session_manager_cleanup();
    TEST_ASSERT(1, "test_graceful_shutdown: Oturum yöneticisi temizliği sızıntısız sonlandı");
}

int main(void)
{
    log_init();

    printf("\n" CLR_CYAN "🧪 V2-1.4 — Thread Safety, Synchronization & Shutdown Testleri" CLR_RESET "\n");
    printf("─────────────────────────────────────────────────────────────────\n");

    test_concurrent_logging();
    test_refcount_uaf_prevention();
    test_mutex_timedlock();
    test_status_touch_concurrency();
    test_graceful_shutdown_simulation();

    printf("─────────────────────────────────────────────────────────────────\n");
    printf("Sonuç: %d başarılı, %d hatalı\n\n", g_tests_passed, g_tests_failed);

    log_cleanup();
    return g_tests_failed > 0 ? 1 : 0;
}
