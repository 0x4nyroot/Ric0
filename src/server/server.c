#include "../../include/thread_pool.h"
#include "../../include/session.h"
#include "../../include/config.h"
#include "../../include/network.h"
#include "../../include/crypto.h"
#include "../../include/protocol.h"
#include "console.h"
#include "server.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <errno.h>

/*
 * ── V2-1.4.3: Graceful Shutdown Sinyal Yönetimi ──
 *
 * Bilgisayar Mühendisliği Notu (Async-Signal-Safe Operations):
 * POSIX sinyal yakalayıcı (signal handler) içinde malloc, printf veya mutex kilitleri
 * gibi senkronizasyon fonksiyonları ASLA çağrılmamalıdır (Undefined Behavior ve Deadlock).
 * Yalnızca 'volatile sig_atomic_t' türünde bir bayrak güvenle güncellenir.
 */
static volatile sig_atomic_t g_shutdown_requested = 0;

static void server_signal_handler(int sig)
{
    (void)sig;
    g_shutdown_requested = 1;
}

int server_is_shutdown_requested(void)
{
    return g_shutdown_requested != 0;
}

void server_request_shutdown(void)
{
    g_shutdown_requested = 1;
}

static void server_setup_signals(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = server_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* SA_RESTART kapalı: blocking sistem çağrıları (fgets/accept/select) uyansın */

    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}

/*
 * Bu fonksiyon server'ı başlatacak.
 * Şimdilik sadece socket oluşturmayı ve dinlemeyi yapacağız.
 */

 static int server_key_exchange(sock_t sockfd, crypto_ctx_t *crypto)
{
    /* 1. RSA anahtar çifti üret (public + private) */
    if (crypto_generate_rsa_keypair(crypto) != 0) {
        return -1;
    }

    /* Public key'i dışarı çıkar */
    uint8_t pubkey_buf[2048];
    size_t pubkey_len = sizeof(pubkey_buf);
    if (crypto_generate_rsa_public_key(crypto, pubkey_buf, &pubkey_len) != 0) {
        return -1;
    }

    /* 2. Public key'i Client'a gönder */
    if (net_send_message(sockfd, pubkey_buf, (uint32_t)pubkey_len) != NET_SUCCESS) {
        return -1;
    }

    /* 3. Client'ın RSA ile şifrelediği AES anahtarını al */
    uint8_t enc_aes_key[512];
    uint32_t enc_key_len;
    if (net_recv_message(sockfd, enc_aes_key, sizeof(enc_aes_key), &enc_key_len) != NET_SUCCESS) {
        return -1;
    }

    /* 4. Şifreli AES anahtarını RSA private key ile çöz */
    size_t dec_len = AES_KEY_LEN;
    if (crypto_rsa_decrypt(crypto->key_pair, enc_aes_key, enc_key_len,
                           crypto->aes_key, &dec_len) != 0) {
        return -1;
    }

    crypto->key_exchanged = 1;
    LOG_INFO("Key exchange successful! AES session started.");
    return 0;
}

static uint32_t g_server_seq = 1;

static void client_session_handler(void *arg) {
    session_t *session = (session_t *)arg;
    if (!session) return;

    /* Worker thread bu oturum üzerinde çalıştığı sürece işaretçiyi kilit altında tut */
    session_retain(session);

    crypto_init();

    if (server_key_exchange(session->socket_fd, &session->crypto) != 0) {
        LOG_ERROR("Key exchange failed for Session #%d", session->id);
        /*
         * Durum Makinesi (State Transition):
         * Anahtar değişimi başarısız olursa istemciyle güvenli kanal kurulamaz.
         * Durum SESSION_DEAD yapılır ve oturum bellekten çıkarılır.
         */
        session_update_status(session->id, SESSION_DEAD);
        session_remove(session->id); // Hata durumunda oturumu listeden çıkar
        session_release(session);    // Worker referansını düşür
        return;
    }
    session_update_status(session->id, SESSION_IDLE); // Oturum durumunu IDLE yap ve zaman damgasını güncelle
    LOG_INFO("Session #%d is now IDLE. Waiting for sysinfo payload...", session->id);

    /*
     * ── V2-1.2.6: İstemciden Sistem Bilgisi (Sysinfo) Alma & Ayrıştırma ──
     *
     * Bilgisayar Mühendisliği Notu (Re-entrancy & Thread Safety):
     * Çok iş parçacıklı (multi-threaded) C programlamasında standart 'strtok()'
     * fonksiyonu dahili statik işaretçi (static pointer) kullandığı için ASLA thread-safe
     * değildir. Bir thread token ayırırken diğer thread onun verisini ezebilir.
     * Bu sebeple re-entrant ve thread-safe olan 'strtok_r()' kullanılır.
     *
     * Güvenlik:
     * - AES-256 ile şifreli paket alınır ve çözülür.
     * - strncpy ile hedef tampon boyutları (buffer sizes) sıkı şekilde sınırlanır
     *   (Buffer Overflow koruması).
     */
    {
        uint8_t enc_sysinfo[768];
        uint32_t enc_len = 0;

        if (net_recv_message(session->socket_fd, enc_sysinfo, sizeof(enc_sysinfo), &enc_len) == NET_SUCCESS) {
            uint8_t sysinfo_proto[768];
            size_t proto_len = 0;

            if (crypto_aes_decrypt(session->crypto.aes_key, enc_sysinfo, enc_len,
                                   sysinfo_proto, &proto_len) == 0) {
                /* Binary protokol paketini deserialize et */
                rshell_header_t si_hdr;
                uint8_t *si_payload = NULL;
                if (rshell_deserialize(sysinfo_proto, proto_len, &si_hdr, &si_payload) != 0) {
                    LOG_WARN("Session #%d: Sysinfo protocol deserialize failed!", session->id);
                } else {
                    /* Payload'dan sysinfo string'ini çıkar */
                    char sysinfo_plain[512];
                    size_t copy_len = si_hdr.length < sizeof(sysinfo_plain) ? si_hdr.length : sizeof(sysinfo_plain) - 1;
                    if (si_payload && copy_len > 0) {
                        memcpy(sysinfo_plain, si_payload, copy_len);
                        sysinfo_plain[copy_len] = '\0';
                    } else {
                        sysinfo_plain[0] = '\0';
                    }
                    free(si_payload);
                    si_payload = NULL;

                    char *saveptr = NULL;
                    char *token = strtok_r(sysinfo_plain, "|", &saveptr);
                    if (token) {
                        strncpy(session->hostname, token, sizeof(session->hostname) - 1);
                        session->hostname[sizeof(session->hostname) - 1] = '\0';
                    }

                    token = strtok_r(NULL, "|", &saveptr);
                    if (token) {
                        strncpy(session->os_info, token, sizeof(session->os_info) - 1);
                        session->os_info[sizeof(session->os_info) - 1] = '\0';
                    }

                    token = strtok_r(NULL, "|", &saveptr);
                    if (token) {
                        strncpy(session->username, token, sizeof(session->username) - 1);
                        session->username[sizeof(session->username) - 1] = '\0';
                    }

                    LOG_INFO("Session #%d sysinfo registered: Host=[%s] OS=[%s] User=[%s]",
                             session->id, session->hostname, session->os_info, session->username);
                }
            } else {
                LOG_WARN("Session #%d: Sysinfo AES decryption failed!", session->id);
            }
        } else {
            LOG_WARN("Session #%d: Could not receive sysinfo payload!", session->id);
        }
    }

    /* 
     * ── 2. V2-1.3.6: Komut Kuyruğu ve IPC Döngüsü ──
     *
     * Operatör konsolundan cmd_queue üzerinden komut bekler (cmd_ready),
     * komutu AES-256 ile şifreleyip istemciye iletir, istemciden dönen
     * çıktıyı çözerek response_buffer'a yazar ve konsol thread'ine (resp_done)
     * sinyal verir. Komut yokken select() ile soketin canlılığını ve
     * istemcinin heartbeat sinyallerini denetler.
     */
    while (1) {
        if (session_get_status(session) == SESSION_DEAD) {
            break;
        }

        /* 1. Komut kuyruğunda bekleyen komut var mı kontrol et / cond_timedwait */
        pthread_mutex_lock(&session->cmd_lock);
        while (!session->cmd_pending && session->status != SESSION_DEAD) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 300000000L; /* 300 ms */
            if (ts.tv_nsec >= 1000000000L) {
                ts.tv_sec += 1;
                ts.tv_nsec -= 1000000000L;
            }
            int rc = pthread_cond_timedwait(&session->cmd_ready, &session->cmd_lock, &ts);
            if (rc != 0) {
                /* Zaman aşımı: döngüden çıkıp soketi kontrol et */
                break;
            }
        }

        if (session->status == SESSION_DEAD) {
            pthread_mutex_unlock(&session->cmd_lock);
            break;
        }

        char current_cmd[4096] = {0};
        int has_cmd = 0;

        if (session->cmd_pending) {
            strncpy(current_cmd, session->cmd_buffer, sizeof(current_cmd) - 1);
            session->cmd_pending = 0;
            has_cmd = 1;
        }
        pthread_mutex_unlock(&session->cmd_lock);

        /* Eğer kill sentinel komutu geldiyse worker döngüsünden çık */
        if (has_cmd && strcmp(current_cmd, "__KILL__") == 0) {
            LOG_INFO("Session #%d received kill sentinel.", session->id);
            break;
        }

        /* 2. Operatör komutunu istemciye gönder ve cevabı bekle */
        if (has_cmd) {
            int is_upload = (strncmp(current_cmd, "upload ", 7) == 0);
            int is_download = (strncmp(current_cmd, "download ", 9) == 0);

            if (is_upload) {
                const char *up_path = current_cmd + 7;
                while (*up_path == ' ') up_path++;
                if (access(up_path, R_OK) != 0) {
                    pthread_mutex_lock(&session->resp_lock);
                    snprintf(session->response_buffer, sizeof(session->response_buffer),
                             "[ERROR] Local file not found: %s", up_path);
                    session->response_ready = 1;
                    pthread_cond_signal(&session->resp_done);
                    pthread_mutex_unlock(&session->resp_lock);
                    continue;
                }
            }

            /* Komutu binary protokol paketi olarak sarmalayıp AES ile şifrele */
            rshell_header_t cmd_hdr = {
                .magic = RSHELL_MAGIC,
                .version = PROTOCOL_VERSION,
                .type = PKT_CMD_EXEC,
                .length = (uint32_t)(strlen(current_cmd) + 1),
                .sequence = g_server_seq++,
                .crc32 = 0
            };
            uint8_t cmd_proto[sizeof(current_cmd) + sizeof(rshell_header_t)];
            size_t cmd_proto_len = 0;
            rshell_serialize(&cmd_hdr, (const uint8_t *)current_cmd, cmd_proto, &cmd_proto_len);

            uint8_t enc_cmd[sizeof(cmd_proto) + 48];
            size_t enc_len = 0;

            if (crypto_aes_encrypt(session->crypto.aes_key, cmd_proto, cmd_proto_len,
                                   enc_cmd, &enc_len) != 0 ||
                net_send_message(session->socket_fd, enc_cmd, (uint32_t)enc_len) != NET_SUCCESS) {

                pthread_mutex_lock(&session->resp_lock);
                snprintf(session->response_buffer, sizeof(session->response_buffer),
                         "[ERROR] Failed to send command to session #%d.", session->id);
                session->response_ready = 1;
                pthread_cond_signal(&session->resp_done);
                pthread_mutex_unlock(&session->resp_lock);
                break;
            }

            /* Dosya transferi işlemi (upload: sunucu gönderir, download: sunucu alır) */
            if (is_upload) {
                const char *up_path = current_cmd + 7;
                while (*up_path == ' ') up_path++;
                LOG_INFO("Session #%d uploading file: %s", session->id, up_path);
                if (net_send_file(session->socket_fd, up_path) != 0) {
                    pthread_mutex_lock(&session->resp_lock);
                    snprintf(session->response_buffer, sizeof(session->response_buffer),
                             "[ERROR] File upload transfer failed: %s", up_path);
                    session->response_ready = 1;
                    pthread_cond_signal(&session->resp_done);
                    pthread_mutex_unlock(&session->resp_lock);
                    continue;
                }
            } else if (is_download) {
                const char *down_path = current_cmd + 9;
                while (*down_path == ' ') down_path++;
                char save_path[MAX_PATH_LEN];
                const char *base = strrchr(down_path, '/');
                const char *fname = base ? base + 1 : down_path;
                snprintf(save_path, sizeof(save_path), "downloaded_%s", fname);
                LOG_INFO("Session #%d downloading remote file '%s' into '%s'", session->id, down_path, save_path);
                if (net_recv_file(session->socket_fd, save_path) != 0) {
                    pthread_mutex_lock(&session->resp_lock);
                    snprintf(session->response_buffer, sizeof(session->response_buffer),
                             "[ERROR] File download transfer failed: %s", down_path);
                    session->response_ready = 1;
                    pthread_cond_signal(&session->resp_done);
                    pthread_mutex_unlock(&session->resp_lock);
                    continue;
                }
            }

            /* İstemciden cevabı al */
            uint8_t enc_resp[CMD_OUTPUT_SIZE + sizeof(rshell_header_t) + 48];
            uint32_t resp_len = 0;

            if (net_recv_message(session->socket_fd, enc_resp, sizeof(enc_resp), &resp_len) != NET_SUCCESS) {
                pthread_mutex_lock(&session->resp_lock);
                snprintf(session->response_buffer, sizeof(session->response_buffer),
                         "[ERROR] Connection lost while waiting for response from session #%d.", session->id);
                session->response_ready = 1;
                pthread_cond_signal(&session->resp_done);
                pthread_mutex_unlock(&session->resp_lock);
                break;
            }

            /* Cevabı AES ile çöz ve binary protokol paketini deserialize et */
            uint8_t resp_proto[CMD_OUTPUT_SIZE + sizeof(rshell_header_t)];
            size_t resp_proto_len = 0;
            if (crypto_aes_decrypt(session->crypto.aes_key, enc_resp, resp_len,
                                   resp_proto, &resp_proto_len) != 0) {
                pthread_mutex_lock(&session->resp_lock);
                snprintf(session->response_buffer, sizeof(session->response_buffer),
                         "[ERROR] Decryption failure on response from session #%d.", session->id);
                session->response_ready = 1;
                pthread_cond_signal(&session->resp_done);
                pthread_mutex_unlock(&session->resp_lock);
                continue;
            }

            rshell_header_t resp_hdr;
            uint8_t *resp_payload = NULL;
            if (rshell_deserialize(resp_proto, resp_proto_len, &resp_hdr, &resp_payload) != 0) {
                pthread_mutex_lock(&session->resp_lock);
                snprintf(session->response_buffer, sizeof(session->response_buffer),
                         "[ERROR] Protocol deserialize failure on response from session #%d.", session->id);
                session->response_ready = 1;
                pthread_cond_signal(&session->resp_done);
                pthread_mutex_unlock(&session->resp_lock);
                if (resp_payload) free(resp_payload);
                continue;
            }

            /* Payload'dan plain text yanıtı çıkar */
            char plain_resp[CMD_OUTPUT_SIZE];
            if (resp_payload && resp_hdr.length > 0) {
                size_t copy_len = resp_hdr.length < sizeof(plain_resp) ? resp_hdr.length : sizeof(plain_resp) - 1;
                memcpy(plain_resp, resp_payload, copy_len);
                plain_resp[copy_len] = '\0';
            } else {
                plain_resp[0] = '\0';
            }
            free(resp_payload);
            resp_payload = NULL;

            /* Cevabı operatöre ilet */
            pthread_mutex_lock(&session->resp_lock);
            strncpy(session->response_buffer, plain_resp, sizeof(session->response_buffer) - 1);
            session->response_buffer[sizeof(session->response_buffer) - 1] = '\0';
            session->response_ready = 1;
            pthread_cond_signal(&session->resp_done);
            pthread_mutex_unlock(&session->resp_lock);

            /* Aktivite zamanını thread-safe güncelle */
            session_touch_session(session);
            continue;
        }

        /* 3. Komut yokken sokette gelen veriyi (Heartbeat/Disconnect) kontrol et */
        fd_set read_fds;
        struct timeval tv;
        FD_ZERO(&read_fds);
        FD_SET(session->socket_fd, &read_fds);
        tv.tv_sec = 0;
        tv.tv_usec = 10000; /* 10 ms */

        int ready = select(session->socket_fd + 1, &read_fds, NULL, NULL, &tv);
        if (ready > 0) {
            uint8_t incoming[512];
            uint32_t in_len = 0;

            if (net_recv_message(session->socket_fd, incoming, sizeof(incoming), &in_len) != NET_SUCCESS) {
                LOG_WARN("Session #%d disconnected.", session->id);
                break;
            }

            /* AES ile çöz ve binary protokol paketini deserialize et */
            uint8_t hb_proto[512];
            size_t hb_proto_len = 0;
            if (crypto_aes_decrypt(session->crypto.aes_key, incoming, in_len,
                                   hb_proto, &hb_proto_len) == 0) {
                rshell_header_t in_hdr;
                uint8_t *in_payload = NULL;
                if (rshell_deserialize(hb_proto, hb_proto_len, &in_hdr, &in_payload) == 0) {
                    /* Payload'dan mesajı çıkar */
                    char dec_msg[256] = {0};
                    if (in_payload && in_hdr.length > 0) {
                        size_t copy_len = in_hdr.length < sizeof(dec_msg) ? in_hdr.length : sizeof(dec_msg) - 1;
                        memcpy(dec_msg, in_payload, copy_len);
                        dec_msg[copy_len] = '\0';
                    }
                    free(in_payload);
                    in_payload = NULL;

                    if (in_hdr.type == PKT_HEARTBEAT || strcmp(dec_msg, "HEARTBEAT") == 0) {
                        /* Heartbeat ACK'ı binary protokol paketi olarak serialize edip gönder */
                        const char *ack_msg = "HEARTBEAT_ACK";
                        rshell_header_t ack_hdr = {
                            .magic = RSHELL_MAGIC,
                            .version = PROTOCOL_VERSION,
                            .type = PKT_HEARTBEAT,
                            .length = (uint32_t)(strlen(ack_msg) + 1),
                            .sequence = g_server_seq++,
                            .crc32 = 0
                        };
                        uint8_t ack_proto[128];
                        size_t ack_proto_len = 0;
                        rshell_serialize(&ack_hdr, (const uint8_t *)ack_msg, ack_proto, &ack_proto_len);

                        uint8_t enc_hb_resp[192];
                        size_t hb_resp_len = 0;
                        if (crypto_aes_encrypt(session->crypto.aes_key, ack_proto, ack_proto_len,
                                               enc_hb_resp, &hb_resp_len) == 0) {
                            net_send_message(session->socket_fd, enc_hb_resp, (uint32_t)hb_resp_len);
                        }
                        /* Heartbeat aktivite zamanını thread-safe güncelle */
                        session_touch_session(session);
                    }
                } else {
                    if (in_payload) free(in_payload);
                }
            }
        }
    }
    
    /*
     * ── Oturum Sonlandırma & Temizlik ──
     *
     * Bilgisayar Mühendisliği Notu (Lifecycle Cleanups):
     * İstemci soketi kapattığında veya ağ koptuğunda:
     * 1. Oturum durumu DEAD olarak işaretlenir (konsol/gözlemci thread'leri için).
     * 2. Bu thread'e ait OpenSSL yapıları serbest bırakılır (crypto_cleanup).
     * 3. 'session_remove()' çağrılarak oturum listeden unregister edilir.
     * 4. 'session_release()' çağrılarak worker thread'in referansı iade edilir.
     *    Eğer başka thread referans tutmuyorsa bellek güvenle free edilir.
     */
    session_update_status(session->id, SESSION_DEAD);
    crypto_cleanup();
    session_remove(session->id);
    session_release(session);
}

typedef struct {
    sock_t server_sock;
    thread_pool_t *pool;
    volatile int running;
} listener_ctx_t;

static void *listener_thread(void *arg)
{
    listener_ctx_t *ctx = (listener_ctx_t *)arg;

    while (ctx->running && !server_is_shutdown_requested()) {
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(ctx->server_sock, &read_fds);

        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 200000; /* 200 ms responsive polling timeout */

        int ready = select(ctx->server_sock + 1, &read_fds, NULL, NULL, &tv);
        if (ready <= 0) {
            /* Zaman aşımı veya sinyal: ctx->running ve shutdown bayrağını denetle */
            continue;
        }

        if (!ctx->running || server_is_shutdown_requested()) {
            break;
        }

        net_conn_t client_conn;

        if (net_accept_connection(ctx->server_sock, &client_conn) == NET_SUCCESS) {
            if (!ctx->running || server_is_shutdown_requested()) {
                CLOSE_SOCKET(client_conn.socket_fd);
                break;
            }

            session_t *new_sess = session_create(&client_conn);
            if (new_sess != NULL) {
                thread_pool_submit(ctx->pool, client_session_handler, (void *)new_sess);
            } else {
                CLOSE_SOCKET(client_conn.socket_fd);
            }
        }
    }
    return NULL;
}

int start_server(uint16_t port)
{
    /* Sinyal yakalayıcıları (SIGINT, SIGTERM) kaydet */
    g_shutdown_requested = 0;
    server_setup_signals();

    // 1. Session Manager'ı başlat
    session_manager_init(MAX_CLIENTS);
    
    // 2. Thread Pool'u başlat
    thread_pool_t *pool = thread_pool_create(THREAD_POOL_SIZE);
    if (!pool) {
        LOG_ERROR("Failed to create thread pool!");
        return -1;
    }

    // 3. Ana Soketi oluştur ve dinlemeye başla
    sock_t server_sock = net_create_socket();
    if (server_sock == INVALID_SOCKET) {
        LOG_ERROR("Socket could not be created!");
        thread_pool_destroy(pool);
        session_manager_cleanup();
        return -1;
    }

    if (net_bind_and_listen(server_sock, port) != NET_SUCCESS) {
        LOG_ERROR("Cannot listen on port %d!", port);
        CLOSE_SOCKET(server_sock);
        thread_pool_destroy(pool);
        session_manager_cleanup();
        return -1;
    }

    LOG_INFO("Server is listening on port %d... Accept listener thread starting.", port);

    /* 4. Kabul Döngüsünü (Accept Loop) Arka Planda Başlat */
    listener_ctx_t listener_ctx;
    listener_ctx.server_sock = server_sock;
    listener_ctx.pool = pool;
    listener_ctx.running = 1;

    pthread_t listener_tid;
    if (pthread_create(&listener_tid, NULL, listener_thread, &listener_ctx) != 0) {
        LOG_ERROR("Failed to create listener thread!");
        CLOSE_SOCKET(server_sock);
        thread_pool_destroy(pool);
        session_manager_cleanup();
        return -1;
    }

    /* 5. Ana İş Parçacığı (Main Thread) -> Operatör Konsolu (Lobby) */
    console_run();

    /*
     * ── 6. Deterministik Çok Aşamalı Kapanış & Temizlik (Graceful Shutdown) ──
     *
     * Bilgisayar Mühendisliği Notu (Teardown Order & Dependency Resolution):
     * Çok iş parçacıklı bir sunucuda kapatma sırası katı bir bağımlılık sırası izlemelidir:
     *   Aşama 1: Sinyal ve bayrak güncellemesi (g_shutdown_requested = 1).
     *   Aşama 2: Yeni bağlantı kabulünün durdurulması ve dinleyici soketin kapatılması.
     *   Aşama 3: Dinleyici iş parçacığının (listener thread) join edilmesi.
     *   Aşama 4: Aktif oturumların soketlerinin kapatılması ve worker döngülerine
     *            kapanış sinyallerinin (cmd_ready / resp_done broadcast) iletilmesi.
     *   Aşama 5: Worker thread havuzunun (thread pool) bekleyen işleri bitirip
     *            tüm iş parçacıklarını join etmesi.
     *   Aşama 6: Oturum yöneticisindeki (session manager) bellek ve kilitlerin temizlenmesi.
     */
    LOG_INFO("Graceful shutdown initiated...");
    server_request_shutdown();

    /* Aşama 2: Dinleyiciyi durdur ve soketini kapat */
    listener_ctx.running = 0;
    CLOSE_SOCKET(server_sock);

    /* Aşama 3: Dinleyici iş parçacığının bitmesini bekle */
    pthread_join(listener_tid, NULL);
    LOG_INFO("Listener thread successfully terminated.");

    /* Aşama 4: Tüm oturumlara kapanış sinyali gönder ve soketleri kapat */
    session_manager_stop_all();
    LOG_INFO("All active sessions notified and sockets closed.");

    /* Aşama 5: Worker thread havuzunu düzgünce kapat (tüm worker'lar join edilir) */
    thread_pool_destroy(pool);
    LOG_INFO("Thread pool destroyed and all worker threads joined.");

    /* Aşama 6: Oturum yöneticisi kaynaklarını ve kilitlerini serbest bırak */
    session_manager_cleanup();

    LOG_INFO("Server shutdown completed cleanly. All resources freed.");
    return 0;
}
