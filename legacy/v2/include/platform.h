/*
 * Platform Soyutlama Katmanı
 * platform.h
 *
 * Linux, macOS ve Windows farkını gizler.
 */

#ifndef PLATFORM_H
#define PLATFORM_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #pragma comment(lib, "ws2_32.lib")
    typedef SOCKET sock_t;
    #define CLOSE_SOCKET(s) closesocket(s)
#else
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
int platform_install_persistence(void);
unsigned int platform_get_jitter_ms(unsigned int base_ms);
void jitter(double min_sec, double max_sec);
void platform_mask_process(int argc, char *argv[], const char *new_name);

#endif /* PLATFORM_H */
