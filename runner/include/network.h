#ifndef RUNNER_NETWORK_H
#define RUNNER_NETWORK_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "protocol.h"
#include "arena.h"
#include "hal/rico_hal_net.h"

#define RICO_DEFAULT_NET_TIMEOUT_MS 5000 // 5 saniye varsayılan I/O zaman aşımı

typedef enum {
    RICO_NET_OK               =  0,
    RICO_NET_ERR_TIMEOUT     = -1,
    RICO_NET_ERR_CONNECT     = -2,
    RICO_NET_ERR_SEND        = -3,
    RICO_NET_ERR_RECV        = -4,
    RICO_NET_ERR_CLOSED      = -5,
    RICO_NET_ERR_INVALID_ARG = -6,
    RICO_NET_ERR_FRAME_BAD   = -7,
    RICO_NET_ERR_BUFFER_OOM  = -8
} net_status_t;

/*
 * TCP Soket Yaşam Döngüsü & Bağlantı Yönetimi
 */
rico_socket_t runner_socket_connect(const char *host, uint16_t port, int timeout_ms);
void runner_socket_close(rico_socket_t sock);

/*
 * Çerçeve Düzeyinde Gönderme & Alma Fonksiyonları
 */
int  runner_socket_send_frame(rico_socket_t sock, const frame_header_t *hdr,
                              const uint8_t *payload, const uint8_t *tag);

int  runner_socket_send_frame_timeout(rico_socket_t sock, const frame_header_t *hdr,
                                      const uint8_t *payload, const uint8_t *tag,
                                      int timeout_ms);

int  runner_socket_recv_frame(rico_socket_t sock, frame_header_t *hdr,
                              uint8_t *payload_buf, size_t max_payload,
                              uint8_t *tag_buf, int timeout_ms);

int  runner_socket_recv_frame_arena(rico_socket_t sock, frame_t *frame_out,
                                    memory_arena_t *arena, int timeout_ms);

/*
 * Düşük Seviyeli Güvenli Bayt Akış Transferleri
 */
int  runner_socket_send_all(rico_socket_t sock, const uint8_t *data, size_t len, int timeout_ms);
int  runner_socket_recv_all(rico_socket_t sock, uint8_t *buf, size_t len, int timeout_ms);

#endif // RUNNER_NETWORK_H
