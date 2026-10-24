#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#if defined(__linux__) || !defined(_WIN32)

#include "hal/rico_hal_interface.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>

bool rico_hal_verify_local_interface_ip(const char *target_ip) {
    if (!target_ip || target_ip[0] == '\0') {
        return false;
    }

    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) == -1) {
        return false; // Fail-closed
    }

    bool matched = false;
    char host_ip[INET6_ADDRSTRLEN];

    for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;

        // Arayüz aktif olmalı (IFF_UP)
        if (!(ifa->ifa_flags & IFF_UP)) continue;

        int family = ifa->ifa_addr->sa_family;
        if (family == AF_INET) {
            struct sockaddr_in *p = (struct sockaddr_in *)ifa->ifa_addr;
            if (inet_ntop(AF_INET, &(p->sin_addr), host_ip, sizeof(host_ip))) {
                if (strcmp(host_ip, target_ip) == 0) {
                    matched = true;
                    break;
                }
            }
        } else if (family == AF_INET6) {
            struct sockaddr_in6 *p = (struct sockaddr_in6 *)ifa->ifa_addr;
            if (inet_ntop(AF_INET6, &(p->sin6_addr), host_ip, sizeof(host_ip))) {
                if (strcmp(host_ip, target_ip) == 0) {
                    matched = true;
                    break;
                }
            }
        }
    }

    freeifaddrs(ifaddr);
    return matched;
}

int rico_hal_get_interface_ips(char ip_list[][64], size_t max_ips) {
    if (!ip_list || max_ips == 0) return 0;

    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) == -1) {
        return 0;
    }

    size_t count = 0;
    char host_ip[INET6_ADDRSTRLEN];

    for (struct ifaddrs *ifa = ifaddr; ifa != NULL && count < max_ips; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        if (!(ifa->ifa_flags & IFF_UP)) continue;

        int family = ifa->ifa_addr->sa_family;
        if (family == AF_INET) {
            struct sockaddr_in *p = (struct sockaddr_in *)ifa->ifa_addr;
            if (inet_ntop(AF_INET, &(p->sin_addr), host_ip, sizeof(host_ip))) {
                strncpy(ip_list[count], host_ip, 63);
                ip_list[count][63] = '\0';
                count++;
            }
        } else if (family == AF_INET6) {
            struct sockaddr_in6 *p = (struct sockaddr_in6 *)ifa->ifa_addr;
            if (inet_ntop(AF_INET6, &(p->sin6_addr), host_ip, sizeof(host_ip))) {
                strncpy(ip_list[count], host_ip, 63);
                ip_list[count][63] = '\0';
                count++;
            }
        }
    }

    freeifaddrs(ifaddr);
    return (int)count;
}

#endif /* __linux__ || !_WIN32 */
