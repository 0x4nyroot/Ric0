#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "network.h"
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netdb.h>
#include <stdio.h>

/* ============================================================================
 * Düşük Seviyeli Zaman Aşımı Yönetimli I/O Transferleri
 * ============================================================================ */

int runner_socket_send_all(int fd, const uint8_t *data, size_t len, int timeout_ms) {
    if (fd < 0 || !data) return RICO_NET_ERR_INVALID_ARG;
    if (len == 0) return RICO_NET_OK;

    size_t sent = 0;
    while (sent < len) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;

        int p = poll(&pfd, 1, timeout_ms);
        if (p == 0) {
            return RICO_NET_ERR_TIMEOUT;
        }
        if (p < 0) {
            if (errno == EINTR) continue;
            return RICO_NET_ERR_SEND;
        }

        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            return RICO_NET_ERR_CLOSED;
        }

        if (pfd.revents & POLLOUT) {
            ssize_t n = send(fd, data + sent, len - sent, MSG_NOSIGNAL);
            if (n > 0) {
                sent += (size_t)n;
            } else if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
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

int runner_socket_recv_all(int fd, uint8_t *buf, size_t len, int timeout_ms) {
    if (fd < 0 || !buf) return RICO_NET_ERR_INVALID_ARG;
    if (len == 0) return RICO_NET_OK;

    size_t recvd = 0;
    while (recvd < len) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int p = poll(&pfd, 1, timeout_ms);
        if (p == 0) {
            return RICO_NET_ERR_TIMEOUT;
        }
        if (p < 0) {
            if (errno == EINTR) continue;
            return RICO_NET_ERR_RECV;
        }

        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            // Soket kapandıysa veya hata varsa
            if (!(pfd.revents & POLLIN)) {
                return RICO_NET_ERR_CLOSED;
            }
        }

        if (pfd.revents & POLLIN) {
            ssize_t n = recv(fd, buf + recvd, len - recvd, 0);
            if (n > 0) {
                recvd += (size_t)n;
            } else if (n == 0) {
                return RICO_NET_ERR_CLOSED; // Karşı taraf kapattı
            } else {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                    continue;
                }
                return RICO_NET_ERR_RECV;
            }
        }
    }
    return RICO_NET_OK;
}

/* ============================================================================
 * TCP Soket Yaşam Döngüsü & Non-Blocking Bağlantı
 * ============================================================================ */

int runner_socket_connect(const char *host, uint16_t port, int timeout_ms) {
    if (!host || port == 0) return RICO_NET_ERR_INVALID_ARG;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo *result = NULL;
    int s = getaddrinfo(host, port_str, &hints, &result);
    if (s != 0 || !result) {
        return RICO_NET_ERR_CONNECT;
    }

    int sockfd = -1;
    for (struct addrinfo *rp = result; rp != NULL; rp = rp->ai_next) {
        sockfd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sockfd < 0) continue;

        // Prevent descriptor leak into forked child processes
        fcntl(sockfd, F_SETFD, FD_CLOEXEC);

        // 1. Non-blocking kipe al
        int flags = fcntl(sockfd, F_GETFL, 0);
        if (flags < 0 || fcntl(sockfd, F_SETFL, flags | O_NONBLOCK) < 0) {
            close(sockfd);
            sockfd = -1;
            continue;
        }

        // 2. TCP_NODELAY aktif et (Nagle algoritmasını devre dışı bırak)
        int nodelay = 1;
        setsockopt(sockfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

        // 3. Bağlantıyı başlat
        int ret = connect(sockfd, rp->ai_addr, rp->ai_addrlen);
        if (ret == 0) {
            // Anında bağlandı
            break;
        }

        if (errno == EINPROGRESS) {
            struct pollfd pfd;
            pfd.fd = sockfd;
            pfd.events = POLLOUT;
            pfd.revents = 0;

            int p = poll(&pfd, 1, timeout_ms);
            if (p > 0 && (pfd.revents & POLLOUT)) {
                int so_error = 0;
                socklen_t len = sizeof(so_error);
                if (getsockopt(sockfd, SOL_SOCKET, SO_ERROR, &so_error, &len) == 0 && so_error == 0) {
                    // Başarıyla bağlandı
                    break;
                }
            }
        }

        // Başarısız oldu, sonraki adrese geç
        close(sockfd);
        sockfd = -1;
    }

    freeaddrinfo(result);
    return (sockfd >= 0) ? sockfd : RICO_NET_ERR_CONNECT;
}

void runner_socket_close(int fd) {
    if (fd >= 0) {
        close(fd);
    }
}

/* ============================================================================
 * Çerçeve Düzeyinde İkili İletişim Motoru
 * ============================================================================ */

int runner_socket_send_frame_timeout(int fd, const frame_header_t *hdr,
                                      const uint8_t *payload, const uint8_t *tag,
                                      int timeout_ms)
{
    if (fd < 0 || !hdr) return RICO_NET_ERR_INVALID_ARG;
    if (hdr->payload_length > 0 && !payload) return RICO_NET_ERR_INVALID_ARG;

    // 1. Başlığı 32-bayt Big-Endian olarak kodla
    uint8_t wire_hdr[RICO_HEADER_SIZE];
    int rc = frame_header_encode(hdr, wire_hdr, sizeof(wire_hdr));
    if (rc != RICO_PROTO_OK) return RICO_NET_ERR_FRAME_BAD;

    // 2. Başlığı gönder
    rc = runner_socket_send_all(fd, wire_hdr, RICO_HEADER_SIZE, timeout_ms);
    if (rc != RICO_NET_OK) return rc;

    // 3. Varsa yükü (payload) gönder
    if (hdr->payload_length > 0) {
        rc = runner_socket_send_all(fd, payload, hdr->payload_length, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    }

    // 4. 16-baytlık Poly1305 AEAD etiketini gönder (Yalnızca FLAG_ENCRYPTED bayrağı set edilmişse)
    if ((hdr->flags & FLAG_ENCRYPTED) != 0) {
        uint8_t zero_tag[RICO_AEAD_TAG_SIZE] = {0};
        const uint8_t *tag_to_send = tag ? tag : zero_tag;
        rc = runner_socket_send_all(fd, tag_to_send, RICO_AEAD_TAG_SIZE, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    }

    return RICO_NET_OK;
}

int runner_socket_send_frame(int fd, const frame_header_t *hdr,
                              const uint8_t *payload, const uint8_t *tag)
{
    return runner_socket_send_frame_timeout(fd, hdr, payload, tag, RICO_DEFAULT_NET_TIMEOUT_MS);
}

int runner_socket_recv_frame(int fd, frame_header_t *hdr,
                              uint8_t *payload_buf, size_t max_payload,
                              uint8_t *tag_buf, int timeout_ms)
{
    if (fd < 0 || !hdr) return RICO_NET_ERR_INVALID_ARG;

    // 1. 32-baytlık ikili başlığı oku
    uint8_t wire_hdr[RICO_HEADER_SIZE];
    int rc = runner_socket_recv_all(fd, wire_hdr, RICO_HEADER_SIZE, timeout_ms);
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
        rc = runner_socket_recv_all(fd, payload_buf, hdr->payload_length, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    }

    // 5. 16-baytlık Poly1305 etiketini oku (Yalnızca FLAG_ENCRYPTED bayrağı set edilmişse)
    if ((hdr->flags & FLAG_ENCRYPTED) != 0) {
        uint8_t tag_local[RICO_AEAD_TAG_SIZE];
        uint8_t *tag_dest = tag_buf ? tag_buf : tag_local;
        rc = runner_socket_recv_all(fd, tag_dest, RICO_AEAD_TAG_SIZE, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    } else if (tag_buf) {
        memset(tag_buf, 0, RICO_AEAD_TAG_SIZE);
    }

    return RICO_NET_OK;
}

int runner_socket_recv_frame_arena(int fd, frame_t *frame_out,
                                    memory_arena_t *arena, int timeout_ms)
{
    if (fd < 0 || !frame_out) return RICO_NET_ERR_INVALID_ARG;

    // 1. Başlığı oku
    uint8_t wire_hdr[RICO_HEADER_SIZE];
    int rc = runner_socket_recv_all(fd, wire_hdr, RICO_HEADER_SIZE, timeout_ms);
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

        rc = runner_socket_recv_all(fd, frame_out->payload, plen, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    } else {
        frame_out->payload = NULL;
    }

    // 3. AEAD etiketini oku (Yalnızca FLAG_ENCRYPTED bayrağı set edilmişse)
    if ((frame_out->header.flags & FLAG_ENCRYPTED) != 0) {
        rc = runner_socket_recv_all(fd, frame_out->tag, RICO_AEAD_TAG_SIZE, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    } else {
        memset(frame_out->tag, 0, RICO_AEAD_TAG_SIZE);
    }

    return RICO_NET_OK;
}
