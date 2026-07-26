/*
 * gHost_Shell — Platform Soyutlama Katmanı
 * platform.h
 *
 * Linux, macOS ve Windows farkını gizler.
 * Aynı kod her platformda çalışır.
 */

#ifndef PLATFORM_H
#define PLATFORM_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
    /* Windows */
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #pragma comment(lib, "ws2_32.lib")
    typedef SOCKET sock_t;
    #define CLOSE_SOCKET(s) closesocket(s)

#else
    /* Linux & macOS */
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <arpa/inet.h>
    #include <unistd.h>
    #include <errno.h>
    #include <fcntl.h>
    #include <sys/select.h>
    typedef int sock_t;
    #define CLOSE_SOCKET(s) close(s)
    #define INVALID_SOCKET (-1)
    #define SOCKET_ERROR   (-1)
#endif

int         platform_init(void);
void        platform_cleanup(void);
int         platform_get_error(void);
const char* platform_error_string(char *buffer, size_t buf_size, int error_code);
void        platform_sleep_ms(unsigned int milliseconds);

#endif /* PLATFORM_H */
