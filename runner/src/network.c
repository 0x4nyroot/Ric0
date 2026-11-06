#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "network.h"
#include "hal/rico_hal_net.h"

#include <string.h>
#include <stdio.h>
#include <errno.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#define poll WSAPoll
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
static inline int get_last_socket_error(void) {
    return WSAGetLastError();
}
static inline bool is_transient_socket_error(int err) {
    return (err == WSAEINTR || err == WSAEWOULDBLOCK);
}
#else
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/socket.h>
static inline int get_last_socket_error(void) {
    return errno;
}
static inline bool is_transient_socket_error(int err) {
    return (err == EINTR || err == EAGAIN || err == EWOULDBLOCK);
}
#endif

/* ============================================================================
 * Düşük Seviyeli Zaman Aşımı Yönetimli I/O Transferleri
 * ============================================================================ */

int runner_socket_send_all(rico_socket_t sock, const uint8_t *data, size_t len, int timeout_ms) {
    if (sock == RICO_INVALID_SOCKET || !data) return RICO_NET_ERR_INVALID_ARG;
    if (len == 0) return RICO_NET_OK;

    size_t sent = 0;
    while (sent < len) {
        struct pollfd pfd;
#if defined(_WIN32)
        pfd.fd = sock;
#else
        pfd.fd = sock;
#endif
        pfd.events = POLLOUT;
        pfd.revents = 0;

        int p = poll(&pfd, 1, timeout_ms);
        if (p == 0) {
            return RICO_NET_ERR_TIMEOUT;
        }
        if (p < 0) {
            int err = get_last_socket_error();
            if (is_transient_socket_error(err)) continue;
            return RICO_NET_ERR_SEND;
        }

        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            return RICO_NET_ERR_CLOSED;
        }

        if (pfd.revents & POLLOUT) {
            ssize_t n = send(sock, (const char *)(data + sent), (int)(len - sent), MSG_NOSIGNAL);
            if (n > 0) {
                sent += (size_t)n;
            } else if (n < 0) {
                int err = get_last_socket_error();
                if (is_transient_socket_error(err)) {
                    continue;
                }
                return RICO_NET_ERR_SEND;
            } else {
                return RICO_NET_ERR_CLOSED;
            }
        }
    }
    return RICO_NET_OK;
}

int runner_socket_recv_all(rico_socket_t sock, uint8_t *buf, size_t len, int timeout_ms) {
    if (sock == RICO_INVALID_SOCKET || !buf) return RICO_NET_ERR_INVALID_ARG;
    if (len == 0) return RICO_NET_OK;

    size_t recvd = 0;
    while (recvd < len) {
        struct pollfd pfd;
        pfd.fd = sock;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int p = poll(&pfd, 1, timeout_ms);
        if (p == 0) {
            return RICO_NET_ERR_TIMEOUT;
        }
        if (p < 0) {
            int err = get_last_socket_error();
            if (is_transient_socket_error(err)) continue;
            return RICO_NET_ERR_RECV;
        }

        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            if (!(pfd.revents & POLLIN)) {
                return RICO_NET_ERR_CLOSED;
            }
        }

        if (pfd.revents & POLLIN) {
            ssize_t n = recv(sock, (char *)(buf + recvd), (int)(len - recvd), 0);
            if (n > 0) {
                recvd += (size_t)n;
            } else if (n == 0) {
                return RICO_NET_ERR_CLOSED;
            } else {
                int err = get_last_socket_error();
                if (is_transient_socket_error(err)) {
                    continue;
                }
                return RICO_NET_ERR_RECV;
            }
        }
    }
    return RICO_NET_OK;
}

/* ============================================================================
 * TCP Soket Yaşam Döngüsü & HAL Bağlantısı
 * ============================================================================ */

rico_socket_t runner_socket_connect(const char *host, uint16_t port, int timeout_ms) {
    if (!host || port == 0) return RICO_INVALID_SOCKET;

    uint32_t t_ms = (timeout_ms > 0) ? (uint32_t)timeout_ms : RICO_DEFAULT_NET_TIMEOUT_MS;
    return rico_hal_socket_connect(host, port, t_ms);
}

void runner_socket_close(rico_socket_t sock) {
    if (sock != RICO_INVALID_SOCKET) {
        rico_hal_socket_close(sock);
    }
}

/* ============================================================================
 * Çerçeve Düzeyinde İkili İletişim Motoru
 * ============================================================================ */

int runner_socket_send_frame_timeout(rico_socket_t sock, const frame_header_t *hdr,
                                      const uint8_t *payload, const uint8_t *tag,
                                      int timeout_ms)
{
    if (sock == RICO_INVALID_SOCKET || !hdr) return RICO_NET_ERR_INVALID_ARG;
    if (hdr->payload_length > 0 && !payload) return RICO_NET_ERR_INVALID_ARG;

    // 1. Başlığı 32-bayt Big-Endian olarak kodla
    uint8_t wire_hdr[RICO_HEADER_SIZE];
    int rc = frame_header_encode(hdr, wire_hdr, sizeof(wire_hdr));
    if (rc != RICO_PROTO_OK) return RICO_NET_ERR_FRAME_BAD;

    // 2. Başlığı gönder
    rc = runner_socket_send_all(sock, wire_hdr, RICO_HEADER_SIZE, timeout_ms);
    if (rc != RICO_NET_OK) return rc;

    // 3. Varsa yükü (payload) gönder
    if (hdr->payload_length > 0) {
        rc = runner_socket_send_all(sock, payload, hdr->payload_length, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    }

    // 4. 16-baytlık Poly1305 AEAD etiketini gönder (Yalnızca FLAG_ENCRYPTED bayrağı set edilmişse)
    if ((hdr->flags & FLAG_ENCRYPTED) != 0) {
        uint8_t zero_tag[RICO_AEAD_TAG_SIZE] = {0};
        const uint8_t *tag_to_send = tag ? tag : zero_tag;
        rc = runner_socket_send_all(sock, tag_to_send, RICO_AEAD_TAG_SIZE, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    }

    return RICO_NET_OK;
}

int runner_socket_send_frame(rico_socket_t sock, const frame_header_t *hdr,
                              const uint8_t *payload, const uint8_t *tag)
{
    return runner_socket_send_frame_timeout(sock, hdr, payload, tag, RICO_DEFAULT_NET_TIMEOUT_MS);
}

int runner_socket_recv_frame(rico_socket_t sock, frame_header_t *hdr,
                              uint8_t *payload_buf, size_t max_payload,
                              uint8_t *tag_buf, int timeout_ms)
{
    if (sock == RICO_INVALID_SOCKET || !hdr) return RICO_NET_ERR_INVALID_ARG;

    // 1. 32-baytlık ikili başlığı oku
    uint8_t wire_hdr[RICO_HEADER_SIZE];
    int rc = runner_socket_recv_all(sock, wire_hdr, RICO_HEADER_SIZE, timeout_ms);
    if (rc != RICO_NET_OK) return rc;

    // 2. Başlığı doğrula ve ayrıştır (Zero-Copy)
    rc = frame_header_decode(wire_hdr, sizeof(wire_hdr), hdr);
    if (rc != RICO_PROTO_OK) return RICO_NET_ERR_FRAME_BAD;

    // 3. Yük boyut denetimi
    if (hdr->payload_length > max_payload) {
        return RICO_NET_ERR_BUFFER_OOM;
    }

    // 4. Varsa yükü oku
    if (hdr->payload_length > 0) {
        if (!payload_buf) return RICO_NET_ERR_INVALID_ARG;
        rc = runner_socket_recv_all(sock, payload_buf, hdr->payload_length, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    }

    // 5. 16-baytlık Poly1305 etiketini oku (Yalnızca FLAG_ENCRYPTED bayrağı set edilmişse)
    if ((hdr->flags & FLAG_ENCRYPTED) != 0) {
        uint8_t tag_local[RICO_AEAD_TAG_SIZE];
        uint8_t *tag_dest = tag_buf ? tag_buf : tag_local;
        rc = runner_socket_recv_all(sock, tag_dest, RICO_AEAD_TAG_SIZE, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    } else if (tag_buf) {
        memset(tag_buf, 0, RICO_AEAD_TAG_SIZE);
    }

    return RICO_NET_OK;
}

int runner_socket_recv_frame_arena(rico_socket_t sock, frame_t *frame_out,
                                    memory_arena_t *arena, int timeout_ms)
{
    if (sock == RICO_INVALID_SOCKET || !frame_out) return RICO_NET_ERR_INVALID_ARG;

    // 1. Başlığı oku
    uint8_t wire_hdr[RICO_HEADER_SIZE];
    int rc = runner_socket_recv_all(sock, wire_hdr, RICO_HEADER_SIZE, timeout_ms);
    if (rc != RICO_NET_OK) return rc;

    rc = frame_header_decode(wire_hdr, sizeof(wire_hdr), &frame_out->header);
    if (rc != RICO_PROTO_OK) return RICO_NET_ERR_FRAME_BAD;

    // 2. Arena üzerinden bellek tahsis et
    uint32_t plen = frame_out->header.payload_length;
    frame_out->payload_len = plen;

    if (plen > 0) {
        if (!arena) return RICO_NET_ERR_INVALID_ARG;
        frame_out->payload = (uint8_t *)arena_alloc(arena, plen);
        if (!frame_out->payload) return RICO_NET_ERR_BUFFER_OOM;

        rc = runner_socket_recv_all(sock, frame_out->payload, plen, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    } else {
        frame_out->payload = NULL;
    }

    // 3. AEAD etiketini oku (Yalnızca FLAG_ENCRYPTED bayrağı set edilmişse)
    if ((frame_out->header.flags & FLAG_ENCRYPTED) != 0) {
        rc = runner_socket_recv_all(sock, frame_out->tag, RICO_AEAD_TAG_SIZE, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    } else {
        memset(frame_out->tag, 0, RICO_AEAD_TAG_SIZE);
    }

    return RICO_NET_OK;
}
