#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "hal/rico_hal_net.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include "hal/win32_compat_shim.h"
#endif

#if defined(_MSC_VER)
#pragma comment(lib, "ws2_32.lib")
#endif

static bool g_wsa_initialized = false;

int rico_hal_net_init(void) {
    if (g_wsa_initialized) return 0;

    WSADATA wsa_data;
    int res = WSAStartup(MAKEWORD(2, 2), &wsa_data);
    if (res != 0) {
        return -1;
    }
    g_wsa_initialized = true;
    return 0;
}

void rico_hal_net_cleanup(void) {
    if (g_wsa_initialized) {
        WSACleanup();
        g_wsa_initialized = false;
    }
}

rico_socket_t rico_hal_socket_connect(const char *ip, uint16_t port, uint32_t timeout_ms) {
    if (!ip || port == 0) return RICO_INVALID_SOCKET;

    if (!g_wsa_initialized) {
        if (rico_hal_net_init() != 0) return RICO_INVALID_SOCKET;
    }

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", port);

    struct addrinfo hints, *res = NULL, *rp = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(ip, port_str, &hints, &res) != 0 || !res) {
        return RICO_INVALID_SOCKET;
    }

    SOCKET sock = INVALID_SOCKET;
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock == INVALID_SOCKET) continue;

        BOOL nodelay = TRUE;
        setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));

        /* Non-blocking moda geçir */
        u_long mode = 1;
        if (ioctlsocket(sock, FIONBIO, &mode) != 0) {
            closesocket(sock);
            sock = INVALID_SOCKET;
            continue;
        }

        int c = connect(sock, rp->ai_addr, (int)rp->ai_addrlen);
        if (c == 0) {
            /* Bağlantı anında sağlandı */
            break;
        }

        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
            fd_set write_fds, err_fds;
            FD_ZERO(&write_fds);
            FD_ZERO(&err_fds);
            FD_SET(sock, &write_fds);
            FD_SET(sock, &err_fds);

            struct timeval tv;
            tv.tv_sec = (long)(timeout_ms / 1000);
            tv.tv_usec = (long)((timeout_ms % 1000) * 1000);

            int sr = select((int)sock + 1, NULL, &write_fds, &err_fds, &tv);
            if (sr > 0 && FD_ISSET(sock, &write_fds) && !FD_ISSET(sock, &err_fds)) {
                int so_error = 0;
                socklen_t len = (socklen_t)sizeof(so_error);
                if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&so_error, &len) == 0 && so_error == 0) {
                    /* Başarılı bağlantı */
                    break;
                }
            }
        }

        closesocket(sock);
        sock = INVALID_SOCKET;
    }

    freeaddrinfo(res);
    return sock;
}

int rico_hal_socket_send(rico_socket_t s, const void *buf, size_t len) {
    if (s == RICO_INVALID_SOCKET || !buf) return -1;
    if (len == 0) return 0;

    const char *ptr = (const char *)buf;
    size_t total_sent = 0;

    while (total_sent < len) {
        fd_set write_fds;
        FD_ZERO(&write_fds);
        FD_SET(s, &write_fds);

        struct timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;

        int sr = select((int)s + 1, NULL, &write_fds, NULL, &tv);
        if (sr <= 0) {
            return -1; /* Zaman aşımı veya soket hatası */
        }

        int n = send(s, ptr + total_sent, (int)(len - total_sent), 0);
        if (n > 0) {
            total_sent += (size_t)n;
        } else if (n == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
                continue;
            }
            return -1;
        } else {
            return -1;
        }
    }

    return 0;
}

int rico_hal_socket_recv(rico_socket_t s, void *buf, size_t len) {
    if (s == RICO_INVALID_SOCKET || !buf) return -1;
    if (len == 0) return 0;

    char *ptr = (char *)buf;
    size_t total_recvd = 0;

    while (total_recvd < len) {
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(s, &read_fds);

        struct timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;

        int sr = select((int)s + 1, &read_fds, NULL, NULL, &tv);
        if (sr <= 0) {
            return -1; /* Zaman aşımı veya soket hatası */
        }

        int n = recv(s, ptr + total_recvd, (int)(len - total_recvd), 0);
        if (n > 0) {
            total_recvd += (size_t)n;
        } else if (n == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
                continue;
            }
            return -1;
        } else {
            return -1; /* EOF: Karşı taraf soketi kapattı */
        }
    }

    return 0;
}

int rico_hal_socket_close(rico_socket_t s) {
    if (s != RICO_INVALID_SOCKET) {
        return closesocket(s);
    }
    return 0;
}

#endif /* _WIN32 */
