/*
 * Ağ İşlemleri Implementasyonu
 * network.c
 */

#include "../../include/network.h"
#include "../../include/crypto.h"
#include "protocol.h"
#include <zlib.h>

/* TCP socket oluştur + SO_REUSEADDR ayarla */
sock_t net_create_socket(void)
{
    sock_t sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == INVALID_SOCKET) {
        LOG_ERROR("Failed to create socket (error: %d)", platform_get_error());
        return INVALID_SOCKET;
    }

    /* Port'u hemen tekrar kullanabilmek için */
    int opt = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    LOG_DEBUG("Socket created (fd: %d)", (int)sock);
    return sock;
}

/* recv/send timeout ayarla */
net_status_t net_set_timeout(sock_t sock, int recv_sec, int send_sec)
{
#ifdef _WIN32
    /* Windows'ta timeout milisaniye cinsinden DWORD */
    DWORD recv_ms = recv_sec * 1000;
    DWORD send_ms = send_sec * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&recv_ms, sizeof(recv_ms));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&send_ms, sizeof(send_ms));
#else
    /* Linux/macOS'ta timeval yapısı */
    struct timeval recv_tv = { .tv_sec = recv_sec, .tv_usec = 0 };
    struct timeval send_tv = { .tv_sec = send_sec, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &recv_tv, sizeof(recv_tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &send_tv, sizeof(send_tv));
#endif
    return NET_SUCCESS;
}

/* Server: porta bağlan + dinlemeye başla */
net_status_t net_bind_and_listen(sock_t sock, uint16_t port)
{
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;          /* IPv4 */
    addr.sin_addr.s_addr = htonl(INADDR_ANY); /* tüm arayüzlerden dinle */
    addr.sin_port        = htons(port);       /* port (network byte order) */

    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR) {
        LOG_ERROR("Bind error on port %d (error: %d)", port, platform_get_error());
        return NET_ERR_BIND;
    }
    
    if (listen(sock, LISTEN_BACKLOG) == SOCKET_ERROR) {
        LOG_ERROR("Listen error (error: %d)", platform_get_error());
        return NET_ERR_LISTEN;
    }

    LOG_INFO("Listening on port %d...", port);
    return NET_SUCCESS;
}

/* Server: gelen bağlantıyı kabul et (blocking) */
net_status_t net_accept_connection(sock_t server_sock, net_conn_t *conn)
{
    struct sockaddr_in client_addr;
    socklen_t addr_len = sizeof(client_addr);

    sock_t client_sock = accept(server_sock, (struct sockaddr *)&client_addr, &addr_len);
    if (client_sock == INVALID_SOCKET) {
        LOG_ERROR("Accept error (error: %d)", platform_get_error());
        return NET_ERR_ACCEPT;
    }

    /* Bağlantı bilgilerini doldur */
    conn->socket_fd = client_sock;
    conn->remote_port = ntohs(client_addr.sin_port);
    inet_ntop(AF_INET, &client_addr.sin_addr, conn->remote_ip, sizeof(conn->remote_ip));
    conn->is_connected = 1;

    LOG_INFO("Connection established from: %s:%d", conn->remote_ip, conn->remote_port);
    return NET_SUCCESS;
}

/* Client: sunucuya bağlan */
net_status_t net_connect(net_conn_t *conn, const char *host, uint16_t port)
{
    sock_t sock = net_create_socket();
    if (sock == INVALID_SOCKET) return NET_ERR_SOCKET;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);

    /* IP string'ini binary'ye çevir */
    if (inet_pton(AF_INET, host, &addr.sin_addr) <= 0) {
        LOG_ERROR("Invalid IP: %s", host);
        CLOSE_SOCKET(sock);
        return NET_ERR_RESOLVE;
    }

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR) {
        LOG_ERROR("Connection failed to %s:%d (error: %d)", host, port, platform_get_error());
        CLOSE_SOCKET(sock);
        return NET_ERR_CONNECT;
    }

    conn->socket_fd = sock;
    conn->remote_port = port;
    strncpy(conn->remote_ip, host, sizeof(conn->remote_ip) - 1);
    conn->is_connected = 1;

    LOG_INFO("Connected to: %s:%d", host, port);
    return NET_SUCCESS;
}

/* Tüm veriyi gönder — eksik kalırsa döngüde devam et */
net_status_t net_send_all(sock_t sock, const void *data, size_t data_len)
{
    const uint8_t *ptr = (const uint8_t *)data;
    size_t remaining = data_len;

    while (remaining > 0) {
        int sent = send(sock, (const char *)ptr, remaining, 0);
        if (sent <= 0) {
            LOG_ERROR("Send error (error: %d)", platform_get_error());
            return NET_ERR_SEND;
        }
        ptr       += sent;
        remaining -= sent;
    }
    return NET_SUCCESS;
}

/* Beklenen miktarda veriyi al — eksik kalırsa döngüde devam et */
net_status_t net_recv_all(sock_t sock, void *buffer, size_t expected_len)
{
    uint8_t *ptr = (uint8_t *)buffer;
    size_t remaining = expected_len;

    while (remaining > 0) {
        int received = recv(sock, (char *)ptr, remaining, 0);
        if (received < 0) {
            LOG_ERROR("Recv error (error: %d)", platform_get_error());
            return NET_ERR_RECV;
        }
        if (received == 0) {
            /* Karşı taraf bağlantıyı kapattı */
            return NET_ERR_CLOSED;
        }
        ptr       += received;
        remaining -= received;
    }
    return NET_SUCCESS;
}

/* Mesaj gönder: önce 4 byte uzunluk, sonra mesaj */
net_status_t net_send_message(sock_t sock, const void *message, uint32_t msg_len)
{
    /* Uzunluğu network byte order'a çevir (big-endian) */
    char http_header[256];
    // 2. snprintf kullanarak HTTP başlığını oluştur ve uzunluğunu al.

    int header_len = snprintf(http_header, sizeof(http_header), 
    "POST / HTTP/1.1\r\n"
                              "Host: 127.0.0.1\r\n"
                              "Content-Length: %u\r\n\r\n", msg_len
    );
     // 3. Oluşturduğumuz HTTP başlığını (http_header) karşı tarafa yolla.

    net_status_t status = net_send_all(sock, http_header, header_len);
    if (status != NET_SUCCESS) return status;

     // 4. Eğer buraya kadar geldiysek, şimdi asıl mesajı yolla.
     return net_send_all(sock, message, msg_len);
    
}

/* Mesaj al: HTTP başlığını ayrıştır ve gövdeyi (payload) oku */
net_status_t net_recv_message(sock_t sock, void *buffer, size_t buf_size, uint32_t *out_len)
{
    if (!buffer || !out_len) return NET_ERR_RECV;

    char header_buf[1024];
    int header_total_len = 0;
    char *delim = NULL;

    /*
     * Performans Optimizasyonu (Issue 7):
     * Tek tek bayt okumak (recv(..., 1, 0)) yüzlerce gereksiz kernel context switch
     * ve strstr taraması yaratır. Bunun yerine MSG_PEEK ile soket kuyruğu
     * tüketilmeden başlık tek seferde taranır ve tam boyutu tespit edilir.
     */
    while (1) {
        int peeked = recv(sock, header_buf, sizeof(header_buf) - 1, MSG_PEEK);
        if (peeked <= 0) return NET_ERR_RECV;
        header_buf[peeked] = '\0';

        delim = strstr(header_buf, "\r\n\r\n");
        if (delim != NULL) {
            header_total_len = (int)((delim + 4) - header_buf);
            break;
        }

        /* 1024 baytı aşmasına rağmen \r\n\r\n bulunamadıysa geçersiz paket */
        if (peeked >= (int)sizeof(header_buf) - 1) {
            return NET_ERR_RECV;
        }

        /* Veri akışı henüz tamamlanmadıysa minimal bekleme */
        platform_sleep_ms(1);
    }

    /* Başlığı tam uzunluğu kadar soketten tüket */
    if (net_recv_all(sock, header_buf, (size_t)header_total_len) != NET_SUCCESS) {
        return NET_ERR_RECV;
    }
    header_buf[header_total_len] = '\0';

    // 2. Başlığın içinde "Content-Length: " yazısını ara
    char *cl_ptr = strstr(header_buf, "Content-Length: ");
    if (!cl_ptr) return NET_ERR_RECV; // Uzunluk yazmıyorsa reddet

    uint32_t msg_len = (uint32_t)atoi(cl_ptr + 16);

    if (msg_len > buf_size){
        LOG_ERROR("Message too large: %u > %zu", msg_len, buf_size);
        return NET_ERR_RECV;
    }
    
    *out_len = msg_len;

    // 3. HTTP başlığını başarıyla ayıkladık, şimdi asıl şifreli mesajı (msg_len kadar) oku
    return net_recv_all(sock, buffer, msg_len);
}

/* Bağlantıyı kapat */
void net_close_connection(net_conn_t *conn)
{
    if (conn && conn->is_connected) {
        CLOSE_SOCKET(conn->socket_fd);
        conn->is_connected = 0;
        LOG_INFO("Connection closed: %s:%d", conn->remote_ip, conn->remote_port);
    }
}

int net_send_file(int sockfd,const char *filepath){

    FILE *fp =fopen(filepath,"rb");
    if(fp == NULL){
        return -1;
    }
    fseek(fp,0,SEEK_END);
    uint32_t total_size = ftell(fp);
    rewind(fp);
    
    rshell_file_chunk_t chunk;
    memset(&chunk,0,sizeof(chunk));
    strncpy(chunk.filename, filepath, sizeof(chunk.filename) - 1);
    chunk.file_size = total_size;
    
    uint32_t offset =0;
    size_t bytes_read;

    while((bytes_read = fread(chunk.data, 1,8192,fp)) > 0 ){
        chunk.chunk_size = bytes_read;
        chunk.chunk_offset = offset;
        chunk.is_last = (offset + bytes_read >= total_size) ? 1 : 0;
         
       chunk.crc32 = crc32(0L,chunk.data,bytes_read);
        /* Paketi Karşı Tarafa Gönder */
        if (net_send_message(sockfd, &chunk, sizeof(chunk)) != NET_SUCCESS) {
            fclose(fp);
            return -1; /* Gönderim hatası */
        }
        
        offset += bytes_read;

        LOG_INFO("Transfer: %%%u", (offset * 100) / total_size);
    }
    fclose(fp);


    uint8_t file_hash[32];
    if(crypto_hash_file(filepath,file_hash) == 0){
        if(net_send_message(sockfd, file_hash,sizeof(file_hash))!= NET_SUCCESS){
            return -1;
        }
         LOG_INFO("File sent. Hash transmitted to remote.");
    }
    else {
        LOG_ERROR("Could not calculate hash of the sent file!");
        return -1;
    }
    return 0;
}

int net_recv_file(int sockfd, const char *save_path) {
    FILE *fp = fopen(save_path, "wb"); // Dosyayı yazma modunda aç
    if (fp == NULL) {
        return -1; // Dosya oluşturulamadı
    }

    rshell_file_chunk_t chunk;
    uint32_t received_len;

    while (1) {
        // Ağı dinle ve paketi bekle
        if (net_recv_message(sockfd, &chunk, sizeof(chunk), &received_len) != NET_SUCCESS) {
            fclose(fp);
            return -1; // Bağlantı koptu veya okuma hatası
        }

        uint32_t calculated_crc = crc32(0L,chunk.data,chunk.chunk_size);
        if(calculated_crc != chunk.crc32){
            LOG_ERROR("Failed checksum");
            fclose(fp);
            return -1;
            
        }


        // Gelen parçayı dosyaya yaz
        if (chunk.chunk_size > 0) {
            fwrite(chunk.data, 1, chunk.chunk_size, fp);
        }

        LOG_INFO("Download: %%%u", ((chunk.chunk_offset + chunk.chunk_size) * 100) / chunk.file_size);


        // Eğer bu son parçaysa döngüyü bitir
        if (chunk.is_last == 1) {
            break;
        }
    }

    fclose(fp);
   /* Göndericiden gelen SHA-256 hash'i al */
      uint8_t sender_hash[32];
    uint32_t hash_len;
    if (net_recv_message(sockfd, sender_hash, sizeof(sender_hash), &hash_len) != NET_SUCCESS) {
        LOG_ERROR("Could not receive hash from sender!");
        return -1;
    }


   uint8_t file_hash[32];
   if (crypto_hash_file(save_path, file_hash) == 0) {
       // 32 byte hash = 64 karakter string + 1 null terminator
       char hash_str[65] = {0};
       for (int i = 0; i < 32; i++) {
           sprintf(hash_str + (i * 2), "%02x", file_hash[i]);
       }
       LOG_INFO("File received. SHA-256 Hash: %s", hash_str);

       /* Kendi hesapladığımız ile gelen hash'i karşılaştır */
        if (memcmp(file_hash, sender_hash, 32) == 0) {
            LOG_INFO("Verification successful! File is intact.");
        } else {
            LOG_ERROR("File might be corrupted.");
            return -1;
        }
   } else {
       LOG_ERROR("Could not calculate hash!");
   }
   return 0;
}

