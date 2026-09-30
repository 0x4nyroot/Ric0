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

    /* 3. Gelen bağlantıyı kabul et (Birisi bağlanana kadar program burada bekler) */
    net_conn_t client_conn;
    // GÖREV 5: ÇÖZÜM
    sttus = net_accept_connection(server_sock, &client_conn);
    
    // GÖREV 6: ÇÖZÜM
    if(sttus != NET_SUCCESS) {
        printf("Error: Connection could not be accepted!\n");
        CLOSE_SOCKET(server_sock);
        return -1;
    }

   /* 4. Şifreleme motorunu başlat ve anahtar değişimi yap */
    crypto_init();
    crypto_ctx_t crypto;
    memset(&crypto, 0, sizeof(crypto));
    if (server_key_exchange(client_conn.socket_fd, &crypto) != 0) {
        LOG_ERROR("Key exchange failed!");
        net_close_connection(&client_conn);
        CLOSE_SOCKET(server_sock);
        return -1;
    }
    LOG_INFO("Client connected and encryption session established!");
    /* 5. Ana İletişim Döngüsü */
    char cmd_buffer[BUFFER_SIZE];
    char out_buffer[CMD_OUTPUT_SIZE];

    while (1) {


        // Ekrana havalı bir prompt bas
        printf("\033[1;31mRric00> \033[0m"); 
        fflush(stdout);

        // Kullanıcıdan komut al
        fgets(cmd_buffer, sizeof(cmd_buffer), stdin);
        cmd_buffer[strcspn(cmd_buffer, "\n")] = 0; // sondaki \n'i sil

        // Komut boşsa (sadece entera basıldıysa) başa dön
        if (strlen(cmd_buffer) == 0) continue;

        // Kullanıcı exit yazdıysa döngüden çık
        if (strcmp(cmd_buffer, "exit") == 0) {
            break; 
        }

        // Komutu client'a yolla

        uint8_t enc_cmd[BUFFER_SIZE + 48];
        size_t enc_cmd_len;

         if (crypto_aes_encrypt(crypto.aes_key, (const uint8_t *)cmd_buffer,
                               strlen(cmd_buffer) + 1, enc_cmd, &enc_cmd_len) != 0) {
            LOG_ERROR("Command could not be encrypted!");
            continue;
        }

        net_send_message(client_conn.socket_fd, enc_cmd, (uint32_t)enc_cmd_len);
        
        /* EĞER KOMUT UPLOAD/DOWNLOAD İSE DOSYAYI GÖNDER/AL */
        if (strncmp(cmd_buffer, "upload ", 7) == 0) {
            char *filename = cmd_buffer + 7;
            net_send_file(client_conn.socket_fd, filename);
        } else if (strncmp(cmd_buffer, "download ", 9) == 0) {
            char *filename = cmd_buffer + 9;
            net_recv_file(client_conn.socket_fd, filename);
        }
        
        /* Client'tan şifreli cevabı al ve AES ile çöz */
        /* Heartbeat'leri atla, asıl komut cevabını bekle */
        while (1) {
            uint8_t enc_resp[CMD_OUTPUT_SIZE + 48];
            uint32_t resp_len;

            if (net_recv_message(client_conn.socket_fd, enc_resp, sizeof(enc_resp), &resp_len) != NET_SUCCESS) {
                LOG_WARN("Connection lost!");
                goto CLEANUP;
            }

            size_t plain_len;
            if (crypto_aes_decrypt(crypto.aes_key, enc_resp, resp_len,
                                   (uint8_t *)out_buffer, &plain_len) != 0) {
                LOG_ERROR("Response could not be decrypted!");
                goto CLEANUP;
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
