/*
 * gHost_Shell — Ağ İşlemleri Katmanı
 * network.h
 *
 * Socket oluşturma, bağlanma, dinleme, veri gönderme/alma.
 * Server ve client tarafında ortak kullanılır.
 */

#ifndef NETWORK_H
#define NETWORK_H

#include "platform.h"
#include "config.h"

/* Durum kodları — her fonksiyon bunlardan birini döndürür */
typedef enum {
    NET_SUCCESS        =  0,
    NET_ERR_SOCKET     = -1,
    NET_ERR_BIND       = -2,
    NET_ERR_LISTEN     = -3,
    NET_ERR_ACCEPT     = -4,
    NET_ERR_CONNECT    = -5,
    NET_ERR_SEND       = -6,
    NET_ERR_RECV       = -7,
    NET_ERR_TIMEOUT    = -8,
    NET_ERR_CLOSED     = -9,
    NET_ERR_RESOLVE    = -10
} net_status_t;

/* Bir bağlantının tüm bilgilerini tutar */
typedef struct {
    sock_t   socket_fd;
    char     remote_ip[64];
    uint16_t remote_port;
    int      is_connected;
} net_conn_t;

/* --- Socket Oluşturma --- */
sock_t       net_create_socket(void);
net_status_t net_set_timeout(sock_t sock, int recv_sec, int send_sec);

/* --- Server Tarafı --- */
net_status_t net_bind_and_listen(sock_t sock, uint16_t port);
net_status_t net_accept_connection(sock_t server_sock, net_conn_t *conn);

/* --- Client Tarafı --- */
net_status_t net_connect(net_conn_t *conn, const char *host, uint16_t port);

/* --- Veri Gönderme/Alma (döngülü, tamamını garantiler) --- */
net_status_t net_send_all(sock_t sock, const void *data, size_t data_len);
net_status_t net_recv_all(sock_t sock, void *buffer, size_t expected_len);

/* --- Mesaj Gönderme/Alma (length-prefix: önce uzunluk sonra veri) --- */
net_status_t net_send_message(sock_t sock, const void *message, uint32_t msg_len);
net_status_t net_recv_message(sock_t sock, void *buffer, size_t buf_size, uint32_t *out_len);

/* --- Bağlantı Kapatma --- */
void net_close_connection(net_conn_t *conn);

#endif /* NETWORK_H */
