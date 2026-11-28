#ifndef RICO_HAL_NET_H
#define RICO_HAL_NET_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include "hal/win32_compat_shim.h"
#endif
typedef SOCKET rico_socket_t;
#define RICO_INVALID_SOCKET INVALID_SOCKET
#define RICO_SOCKET_ERROR   SOCKET_ERROR
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
typedef int rico_socket_t;
#define RICO_INVALID_SOCKET (-1)
#define RICO_SOCKET_ERROR   (-1)
#endif

/**
 * rico_hal_net_init:
 * Ağ alt sistemini ilklendirir (Windows'ta WSAStartup(2.2), POSIX'te no-op döner).
 */
int rico_hal_net_init(void);

/**
 * rico_hal_net_cleanup:
 * Ağ alt sistemini temizler (Windows'ta WSACleanup, POSIX'te no-op).
 */
void rico_hal_net_cleanup(void);

/**
 * rico_hal_socket_connect:
 * Belirtilen IPv4/IPv6 ve port adresine zaman aşımlı TCP bağlantısı açar.
 */
rico_socket_t rico_hal_socket_connect(const char *ip, uint16_t port, uint32_t timeout_ms);

/**
 * rico_hal_socket_send:
 * Soket üzerinden tamponun tamamını (len bayt) gönderir.
 */
int rico_hal_socket_send(rico_socket_t s, const void *buf, size_t len);

/**
 * rico_hal_socket_recv:
 * Soket üzerinden tam len bayt veri okur (tamamlanana veya hata/EOF oluşana kadar).
 */
int rico_hal_socket_recv(rico_socket_t s, void *buf, size_t len);

/**
 * rico_hal_socket_close:
 * Soketi işletim sistemine uygun şekilde kapatır.
 */
int rico_hal_socket_close(rico_socket_t s);

#endif /* RICO_HAL_NET_H */
