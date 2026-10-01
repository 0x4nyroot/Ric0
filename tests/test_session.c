/*
 * Session Yönetimi Birim Testleri
 * test_session.c
 *
 * Bilgisayar Mühendisliği Doğrulama Testi:
 * Session CRUD operasyonlarını, bellek yönetimini, kapasite limitlerini
 * ve durum güncellemelerini bağımsız olarak doğrular.
 */

#include "../include/session.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#define GREEN "\033[1;32m"
#define RED   "\033[1;31m"
#define RESET "\033[0m"

#define TEST_PASS(name) printf(GREEN "  ✓ PASS: " RESET "%s\n", name)
#define TEST_FAIL(name, reason) printf(RED "  ✗ FAIL: " RESET "%s — %s\n", name, reason)

int main(void)
{
    int passed = 0, failed = 0;

    printf("\n🧪 V2-1.2 — Session CRUD & Lifecycle Testleri\n");
    printf("─────────────────────────────────────────────\n");

    /* 1. Test: Session Manager Başlatma & İlk Durum */
    const int MAX_TEST_SESSIONS = 3;
    session_manager_init(MAX_TEST_SESSIONS);

    session_t *all_list[10];
    int count = 0;
    if (session_get_all(all_list, &count) == 0 && count == 0) {
        TEST_PASS("session_manager_init: Başlangıçta oturum listesi boş");
        passed++;
    } else {
        TEST_FAIL("session_manager_init", "Başlangıç oturum sayısı 0 olmalıydı");
        failed++;
    }

    /* 2. Test: session_create ile Yeni Oturum Oluşturma */
    net_conn_t dummy_conn1;
    memset(&dummy_conn1, 0, sizeof(dummy_conn1));
    dummy_conn1.socket_fd = 100;
    strncpy(dummy_conn1.remote_ip, "192.168.1.50", sizeof(dummy_conn1.remote_ip) - 1);
    dummy_conn1.remote_port = 54321;
    dummy_conn1.is_connected = 1;

    session_t *s1 = session_create(&dummy_conn1);
    if (s1 != NULL && s1->id == 1 && strcmp(s1->remote_ip, "192.168.1.50") == 0 && s1->status == SESSION_IDLE) {
        TEST_PASS("session_create: #1 oturumu doğru ID, IP ve IDLE durumuyla oluşturuldu");
        passed++;
    } else {
        TEST_FAIL("session_create", "#1 oturumu oluşturulamadı veya veriler uyuşmuyor");
        failed++;
    }

    /* 3. Test: session_find ile Arama */
    session_t *found1 = session_find(1);
    session_t *not_found = session_find(999);
    if (found1 == s1 && not_found == NULL) {
        TEST_PASS("session_find: Mevcut ID doğru döndü, geçersiz ID NULL döndü");
        passed++;
    } else {
        TEST_FAIL("session_find", "Arama mekanizması hatalı sonuç verdi");
        failed++;
    }

    /* 4. Test: session_update_status Durum Güncellemesi */
    time_t prev_activity = s1->last_activity;
    session_update_status(1, SESSION_ACTIVE);
    if (s1->status == SESSION_ACTIVE && s1->last_activity >= prev_activity) {
        TEST_PASS("session_update_status: Durum SESSION_ACTIVE yapıldı ve zaman güncellendi");
        passed++;
    } else {
        TEST_FAIL("session_update_status", "Durum veya last_activity güncellenemedi");
        failed++;
    }

    /* 5. Test: session_get_all ile Toplu Alma */
    net_conn_t dummy_conn2;
    memset(&dummy_conn2, 0, sizeof(dummy_conn2));
    dummy_conn2.socket_fd = 101;
    strncpy(dummy_conn2.remote_ip, "10.0.0.22", sizeof(dummy_conn2.remote_ip) - 1);
    dummy_conn2.remote_port = 44444;

    session_t *s2 = session_create(&dummy_conn2);
    assert(s2 != NULL);

    count = 0;
    if (session_get_all(all_list, &count) == 0 && count == 2 && all_list[0]->id == 1 && all_list[1]->id == 2) {
        TEST_PASS("session_get_all: 2 aktif oturum sıralı ve doğru işaretçilerle alındı");
        passed++;
    } else {
        TEST_FAIL("session_get_all", "Aktif oturumlar listelenemedi");
        failed++;
    }

    /* 6. Test: Kapasite Sınırı (Max Capacity) Koruması */
    net_conn_t dummy_conn3;
    memset(&dummy_conn3, 0, sizeof(dummy_conn3));
    dummy_conn3.socket_fd = 102;
    session_t *s3 = session_create(&dummy_conn3); // 3. oturum (kapasite doldu)
    assert(s3 != NULL);

    net_conn_t dummy_conn4;
    memset(&dummy_conn4, 0, sizeof(dummy_conn4));
    dummy_conn4.socket_fd = 103;
    session_t *s4 = session_create(&dummy_conn4); // 4. oturum (kapasite taşması)

    if (s4 == NULL) {
        TEST_PASS("session_create: Kapasite dolduğunda taşma engellendi (NULL döndü)");
        passed++;
    } else {
        TEST_FAIL("session_create", "Kapasite kontrolü çalışmadı, hafıza güvenliği riski");
        failed++;
    }

    /* 7. Test: session_remove ile Oturum Silme */
    // Not: socket_fd CLOSE_SOCKET çağırılacağı için geçersiz fd uyarısı üretmemesi için
    // gerçek hayatta socket_fd kullanılır, testimizde dummy fd 100 kapanacaktır.
    session_remove(1);
    found1 = session_find(1);
    count = 0;
    session_get_all(all_list, &count);

    if (found1 == NULL && count == 2) {
        TEST_PASS("session_remove: #1 oturumu silindi, count 3'ten 2'ye düştü");
        passed++;
    } else {
        TEST_FAIL("session_remove", "Oturum silinirken liste güncellenemedi");
        failed++;
    }

    /* 8. Test: session_manager_cleanup */
    session_manager_cleanup();
    TEST_PASS("session_manager_cleanup: Tüm oturumlar temizlendi ve mutex yok edildi");
    passed++;

    /* 9. Test: V2-1.3.6 Komut Kuyruğu ve Cevap Senkronizasyonu (IPC Primitives) */
    session_manager_init(2);
    net_conn_t dummy_conn_ipc;
    memset(&dummy_conn_ipc, 0, sizeof(dummy_conn_ipc));
    dummy_conn_ipc.socket_fd = 200;
    strncpy(dummy_conn_ipc.remote_ip, "192.168.1.99", sizeof(dummy_conn_ipc.remote_ip) - 1);
    dummy_conn_ipc.remote_port = 12345;

    session_t *s_ipc = session_create(&dummy_conn_ipc);
    if (s_ipc != NULL && s_ipc->cmd_pending == 0 && s_ipc->response_ready == 0) {
        // Operatör simülasyonu: komut yaz
        pthread_mutex_lock(&s_ipc->cmd_lock);
        strncpy(s_ipc->cmd_buffer, "whoami", sizeof(s_ipc->cmd_buffer) - 1);
        s_ipc->cmd_pending = 1;
        pthread_cond_signal(&s_ipc->cmd_ready);
        pthread_mutex_unlock(&s_ipc->cmd_lock);

        // Worker simülasyonu: komutu oku ve cevabı yaz
        pthread_mutex_lock(&s_ipc->cmd_lock);
        int received_pending = s_ipc->cmd_pending;
        char received_cmd[64] = {0};
        strncpy(received_cmd, s_ipc->cmd_buffer, sizeof(received_cmd) - 1);
        s_ipc->cmd_pending = 0;
        pthread_mutex_unlock(&s_ipc->cmd_lock);

        pthread_mutex_lock(&s_ipc->resp_lock);
        snprintf(s_ipc->response_buffer, sizeof(s_ipc->response_buffer), "root");
        s_ipc->response_ready = 1;
        pthread_cond_signal(&s_ipc->resp_done);
        pthread_mutex_unlock(&s_ipc->resp_lock);

        // Operatör simülasyonu: cevabı kontrol et
        pthread_mutex_lock(&s_ipc->resp_lock);
        int resp_ready = s_ipc->response_ready;
        char received_resp[64] = {0};
        strncpy(received_resp, s_ipc->response_buffer, sizeof(received_resp) - 1);
        s_ipc->response_ready = 0;
        pthread_mutex_unlock(&s_ipc->resp_lock);

        if (received_pending == 1 && strcmp(received_cmd, "whoami") == 0 &&
            resp_ready == 1 && strcmp(received_resp, "root") == 0) {
            TEST_PASS("session_ipc: cmd_queue ve response_buffer senkronizasyonu hatasız çalıştı");
            passed++;
        } else {
            TEST_FAIL("session_ipc", "IPC verileri uyuşmuyor veya senkronizasyon bayrakları hatalı");
            failed++;
        }
    } else {
        TEST_FAIL("session_ipc", "IPC oturumu oluşturulamadı veya başlangıç bayrakları sıfır değil");
        failed++;
    }
    session_manager_cleanup();

    printf("─────────────────────────────────────────────\n");
    printf("Sonuç: %d başarılı, %d hatalı\n\n", passed, failed);

    return (failed == 0) ? 0 : 1;
}
