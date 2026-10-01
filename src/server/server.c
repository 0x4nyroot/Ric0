#include "../../include/thread_pool.h"
#include "../../include/session.h"
#include "../../include/config.h"
#include "../../include/network.h"
#include "../../include/crypto.h"
#include "console.h"
#include <stdio.h>
#include <string.h>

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

static void client_session_handler(void *arg) {
    session_t *session = (session_t *)arg;

    crypto_init();

    if (server_key_exchange(session->socket_fd, &session->crypto) != 0) {
        LOG_ERROR("Key exchange failed for Session #%d", session->id);
        /*
         * Durum Makinesi (State Transition):
         * Anahtar değişimi başarısız olursa istemciyle güvenli kanal kurulamaz.
         * Durum SESSION_DEAD yapılır ve oturum bellekten çıkarılır.
         */
        session_update_status(session->id, SESSION_DEAD);
        session_remove(session->id); // Hata durumunda oturumu güvenle sonlandır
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
        uint8_t enc_sysinfo[512];
        uint32_t enc_len = 0;

        if (net_recv_message(session->socket_fd, enc_sysinfo, sizeof(enc_sysinfo), &enc_len) == NET_SUCCESS) {
            char sysinfo_plain[512];
            size_t plain_len = 0;

            if (crypto_aes_decrypt(session->crypto.aes_key, enc_sysinfo, enc_len,
                                   (uint8_t *)sysinfo_plain, &plain_len) == 0) {
                // Buffer sonunu null-terminate et
                if (plain_len < sizeof(sysinfo_plain)) {
                    sysinfo_plain[plain_len] = '\0';
                } else {
                    sysinfo_plain[sizeof(sysinfo_plain) - 1] = '\0';
                }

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
            } else {
                LOG_WARN("Session #%d: Sysinfo AES decryption failed!", session->id);
            }
        } else {
            LOG_WARN("Session #%d: Could not receive sysinfo payload!", session->id);
        }
    }

    /* 2. Bekleme Döngüsü 
     * İleride (V2-1.3) buraya bir komut kuyruğu (cmd_queue) ekleyeceğiz.
     * Şimdilik sadece bağlantıyı ayakta tutmak için istemciden gelenleri dinliyoruz.
     */
    char buf[1024];
    uint32_t len;

    while (1) {
        // İstemciden bir şey gelirse (örneğin heartbeat veya cevap)
        if (net_recv_message(session->socket_fd, buf, sizeof(buf), &len) != NET_SUCCESS) {
            LOG_WARN("Session #%d disconnected.", session->id);
            break;
        }
        
        // Şimdilik gelenleri sadece loglayıp geçiyoruz 
        // İleride gelen cevapları operatörün ekranına (konsola) yönlendireceğiz.
    }
    
    /*
     * ── Oturum Sonlandırma & Temizlik ──
     *
     * Bilgisayar Mühendisliği Notu (Lifecycle Cleanups):
     * İstemci soketi kapattığında veya ağ koptuğunda:
     * 1. Oturum durumu DEAD olarak işaretlenir (konsol/gözlemci thread'leri için).
     * 2. Bu thread'e ait OpenSSL yapıları serbest bırakılır (crypto_cleanup).
     * 3. 'session_remove()' çağrılarak soket kapatılır (CLOSE_SOCKET) ve session_t
     *    yapısı free edilerek bellek sızıntısı (memory leak) önlenir.
     */
    session_update_status(session->id, SESSION_DEAD);
    crypto_cleanup();
    session_remove(session->id);
}

typedef struct {
    sock_t server_sock;
    thread_pool_t *pool;
    volatile int running;
} listener_ctx_t;

static void *listener_thread(void *arg)
{
    listener_ctx_t *ctx = (listener_ctx_t *)arg;

    while (ctx->running) {
        net_conn_t client_conn;

        if (net_accept_connection(ctx->server_sock, &client_conn) == NET_SUCCESS) {
            if (!ctx->running) {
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

    /* 6. Kapanış & Temizlik (Graceful Shutdown) */
    LOG_INFO("Shutting down listener and stopping background threads...");
    listener_ctx.running = 0;
    CLOSE_SOCKET(server_sock); /* Bloklanan accept() çağrısını serbest bırak */
    pthread_join(listener_tid, NULL);

    thread_pool_destroy(pool);
    session_manager_cleanup();
    LOG_INFO("Server shutdown completed cleanly.");
    return 0;
}
