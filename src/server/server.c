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
    LOG_INFO("Anahtar degisimi basarili! AES oturumu basladi.");
    return 0;
}


int start_server(uint16_t port)
{
    /* 1. Socket'i oluştur (Bu senin kapın) */
    sock_t server_sock;
    server_sock = net_create_socket();

    if (server_sock == INVALID_SOCKET) {
        printf("Hata: Socket olusturulamadi!\n");
        return -1;
    }

    /* 2. Socket'i porta bağla ve dinlemeye başla */
    net_status_t sttus;
    sttus = net_bind_and_listen(server_sock, port);
    if(sttus != NET_SUCCESS) {
        printf("Hata: Baglanti dinlenemiyor!\n");
        CLOSE_SOCKET(server_sock);
        return -1;
    }

    /* 3. Gelen bağlantıyı kabul et (Birisi bağlanana kadar program burada bekler) */
    net_conn_t client_conn;
    // GÖREV 5: ÇÖZÜM
    sttus = net_accept_connection(server_sock, &client_conn);
    
    // GÖREV 6: ÇÖZÜM
    if(sttus != NET_SUCCESS) {
        printf("Hata: Baglanti kabul edilemedi!\n");
        CLOSE_SOCKET(server_sock);
        return -1;
    }

    /* 4. Ana İletişim Döngüsü */
    char cmd_buffer[BUFFER_SIZE];
    char out_buffer[CMD_OUTPUT_SIZE];
    uint32_t recv_len;

    while (1) {
        // Ekrana havalı bir prompt bas
        printf("\033[1;31mgHost> \033[0m"); 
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
        net_send_message(client_conn.socket_fd, cmd_buffer, strlen(cmd_buffer) + 1);
        
        // Client'ın gönderdiği çıktıyı al
        sttus = net_recv_message(client_conn.socket_fd, out_buffer, sizeof(out_buffer), &recv_len);
        if(sttus != NET_SUCCESS) {
            break; // Bağlantı koptu veya hata oldu, çık
        }
        else {
            printf("%s\n", out_buffer); // Çıktıyı ekrana bas
        }
    }
    /* 5. Temizlik (Döngüden çıkınca bağlantıları kapat) */
    LOG_INFO("Server kapatiliyor...");
    net_close_connection(&client_conn);
    CLOSE_SOCKET(server_sock);
    return 0;
}
