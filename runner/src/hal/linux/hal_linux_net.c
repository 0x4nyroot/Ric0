#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#if defined(__linux__) || !defined(_WIN32)

#include "hal/rico_hal_net.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>

int rico_hal_net_init(void) {
    return 0; /* POSIX sistemlerde ön ilklendirme gerekmez */
}

void rico_hal_net_cleanup(void) {
    /* POSIX sistemlerde temizlik gerekmez */
}

static bool set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags == -1) return false;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) != -1;
}

rico_socket_t rico_hal_socket_connect(const char *ip, uint16_t port, uint32_t timeout_ms) {
    if (!ip || port == 0) return RICO_INVALID_SOCKET;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", port);

    struct addrinfo hints, *res = NULL, *rp = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;     /* IPv4 veya IPv6 */
    hints.ai_socktype = SOCK_STREAM; /* TCP */

    if (getaddrinfo(ip, port_str, &hints, &res) != 0 || !res) {
        return RICO_INVALID_SOCKET;
    }

    int sock = -1;
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock < 0) continue;

        /* Kapatırken RST göndermemesi için normal linger ayarı */
        int nodelay = 1;
        setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

        if (!set_nonblocking(sock)) {
            close(sock);
            sock = -1;
            continue;
        }

        int c = connect(sock, rp->ai_addr, rp->ai_addrlen);
        if (c == 0) {
            /* Hemen bağlandı */
            break;
        }

        if (errno == EINPROGRESS) {
            struct pollfd pfd;
            pfd.fd = sock;
            pfd.events = POLLOUT;
            pfd.revents = 0;

            int pr = poll(&pfd, 1, (int)timeout_ms);
            if (pr > 0 && (pfd.revents & POLLOUT)) {
                int so_error = 0;
                socklen_t len = sizeof(so_error);
                if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &len) == 0 && so_error == 0) {
                    /* Başarıyla bağlandı */
                    break;
                }
            }
        }

        close(sock);
        sock = -1;
    }

    freeaddrinfo(res);
    return sock;
}

int rico_hal_socket_send(rico_socket_t s, const void *buf, size_t len) {
    if (s < 0 || !buf) return -1;
    if (len == 0) return 0;

    const uint8_t *ptr = (const uint8_t *)buf;
    size_t total_sent = 0;

    while (total_sent < len) {
        struct pollfd pfd;
        pfd.fd = s;
        pfd.events = POLLOUT;
        pfd.revents = 0;

        int pr = poll(&pfd, 1, 5000);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            return -1; /* Zaman aşımı veya soket hatası */
        }

        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            return -1;
        }

        if (pfd.revents & POLLOUT) {
            ssize_t n = send(s, ptr + total_sent, len - total_sent, MSG_NOSIGNAL);
            if (n > 0) {
                total_sent += (size_t)n;
            } else if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                    continue;
                }
                return -1;
            } else {
                return -1;
            }
        }
    }

    return 0;
}

int rico_hal_socket_recv(rico_socket_t s, void *buf, size_t len) {
    if (s < 0 || !buf) return -1;
    if (len == 0) return 0;

    uint8_t *ptr = (uint8_t *)buf;
    size_t total_recvd = 0;

    while (total_recvd < len) {
        struct pollfd pfd;
        pfd.fd = s;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pr = poll(&pfd, 1, 5000);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            return -1; /* Zaman aşımı veya hata */
        }

        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            return -1;
        }

        if (pfd.revents & POLLIN) {
            ssize_t n = recv(s, ptr + total_recvd, len - total_recvd, 0);
            if (n > 0) {
                total_recvd += (size_t)n;
            } else if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                    continue;
                }
                return -1;
            } else {
                return -1; /* EOF - Bağlantı karşı tarafça kapatıldı */
            }
        }
    }

    return 0;
}

int rico_hal_socket_close(rico_socket_t s) {
    if (s >= 0) {
        return close(s);
    }
    return 0;
}

#endif /* __linux__ || !_WIN32 */
