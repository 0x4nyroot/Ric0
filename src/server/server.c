#include "../../include/thread_pool.h"
#include "../../include/session.h"
#include "../../include/config.h"
#include "../../include/network.h"
#include "../../include/crypto.h"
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
        session_remove(session->id); // Hata varsa oturumu sil ve çık
        return;
    
    }
    session->status = SESSION_IDLE;      // oturum durumunu idle olarak ayarla
    LOG_INFO("Session #%d is now IDLE and ready.", session->id);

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
    
    // Bağlantı koparsa veya döngü biterse temizlik yap
    crypto_cleanup();
    session_remove(session->id);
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
        return -1;
    }

    if (net_bind_and_listen(server_sock, port) != NET_SUCCESS) {
        LOG_ERROR("Cannot listen on port %d!", port);
        CLOSE_SOCKET(server_sock);
        return -1;
    }

    LOG_INFO("Server is listening on port %d... Waiting for clients.", port);

    /* 4. Ana Kabul Döngüsü (Karşılama Görevlisi) */
    while (1) {
        net_conn_t client_conn;
        
        // Yeni birisi bağlanana kadar burada bekler
        if (net_accept_connection(server_sock, &client_conn) == NET_SUCCESS) {
            
            // Bağlantı başarılı! Hemen yeni bir session (oturum) aç
            session_t *new_sess = session_create(&client_conn);
            
            if (new_sess != NULL) {
                // Oturumu Thread Pool'a fırlat. Artık onunla bir Worker ilgilenecek.
                thread_pool_submit(pool, client_session_handler, (void *)new_sess);
            } else {
                // Eğer kapasite doluysa, adamın yüzüne kapıyı kapat
                CLOSE_SOCKET(client_conn.socket_fd);
            }

            /* Heartbeat mi yoksa gerçek cevap mı? */
            if (strcmp(out_buffer, "HEARTBEAT") == 0) {
                /* Heartbeat geldi, sessizce cevap ver ve tekrar dinle */
                uint8_t enc_hb[128];
                size_t enc_hb_len;
                crypto_aes_encrypt(crypto.aes_key, (const uint8_t *)"OK", 3, enc_hb, &enc_hb_len);
                net_send_message(client_conn.socket_fd, enc_hb, (uint32_t)enc_hb_len);
                continue; /* Tekrar oku, asıl cevabı bekle */
            }

            /* Gerçek cevap geldi, döngüden çık */
            break;
        }

        printf("%s\n", out_buffer);
    }

CLEANUP:
    /* 6. Temizlik */
    crypto_cleanup();
    LOG_INFO("Server shutting down...");
    net_close_connection(&client_conn);
    CLOSE_SOCKET(server_sock);
    return 0;
}
