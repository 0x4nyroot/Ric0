#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "hal/rico_hal_interface.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include "hal/win32_compat_shim.h"
#endif

#if defined(_MSC_VER)
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#endif

static PIP_ADAPTER_ADDRESSES hal_windows_get_adapters(void) {
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG outBufLen = 15000;
    PIP_ADAPTER_ADDRESSES pAddresses = (PIP_ADAPTER_ADDRESSES)malloc(outBufLen);
    if (!pAddresses) return NULL;

    DWORD dwRetVal = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, pAddresses, &outBufLen);
    if (dwRetVal == ERROR_BUFFER_OVERFLOW) {
        free(pAddresses);
        pAddresses = (PIP_ADAPTER_ADDRESSES)malloc(outBufLen);
        if (!pAddresses) return NULL;
        dwRetVal = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, pAddresses, &outBufLen);
    }

    if (dwRetVal != NO_ERROR) {
        free(pAddresses);
        return NULL;
    }

    return pAddresses;
}

bool rico_hal_verify_local_interface_ip(const char *target_ip) {
    if (!target_ip || target_ip[0] == '\0') return false;

    /* Loopback her zaman geçerli yerel arayüzdür */
    if (strcmp(target_ip, "127.0.0.1") == 0 || strcmp(target_ip, "::1") == 0) {
        return true;
    }

    PIP_ADAPTER_ADDRESSES pAddresses = hal_windows_get_adapters();
    if (!pAddresses) return false;

    bool matched = false;
    char host_ip[INET6_ADDRSTRLEN];

    for (PIP_ADAPTER_ADDRESSES pCurr = pAddresses; pCurr != NULL && !matched; pCurr = pCurr->Next) {
        if (pCurr->OperStatus != IfOperStatusUp) continue;

        for (PIP_ADAPTER_UNICAST_ADDRESS pUni = pCurr->FirstUnicastAddress; pUni != NULL; pUni = pUni->Next) {
            if (!pUni->Address.lpSockaddr) continue;

            int family = pUni->Address.lpSockaddr->sa_family;
            if (family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)pUni->Address.lpSockaddr;
                if (inet_ntop(AF_INET, &(sin->sin_addr), host_ip, sizeof(host_ip))) {
                    if (strcmp(host_ip, target_ip) == 0) {
                        matched = true;
                        break;
                    }
                }
            } else if (family == AF_INET6) {
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)pUni->Address.lpSockaddr;
                if (inet_ntop(AF_INET6, &(sin6->sin6_addr), host_ip, sizeof(host_ip))) {
                    if (strcmp(host_ip, target_ip) == 0) {
                        matched = true;
                        break;
                    }
                }
            }
        }
    }

    free(pAddresses);
    return matched;
}

int rico_hal_get_interface_ips(char ip_list[][64], size_t max_ips) {
    if (!ip_list || max_ips == 0) return 0;

    PIP_ADAPTER_ADDRESSES pAddresses = hal_windows_get_adapters();
    if (!pAddresses) return 0;

    size_t count = 0;
    char host_ip[64];

    for (PIP_ADAPTER_ADDRESSES pCurr = pAddresses; pCurr != NULL && count < max_ips; pCurr = pCurr->Next) {
        if (pCurr->OperStatus != IfOperStatusUp) continue;

        for (PIP_ADAPTER_UNICAST_ADDRESS pUni = pCurr->FirstUnicastAddress; pUni != NULL && count < max_ips; pUni = pUni->Next) {
            if (!pUni->Address.lpSockaddr) continue;

            int family = pUni->Address.lpSockaddr->sa_family;
            if (family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)pUni->Address.lpSockaddr;
                if (inet_ntop(AF_INET, &(sin->sin_addr), host_ip, sizeof(host_ip))) {
                    snprintf(ip_list[count], 64, "%s", host_ip);
                    count++;
                }
            } else if (family == AF_INET6) {
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)pUni->Address.lpSockaddr;
                if (inet_ntop(AF_INET6, &(sin6->sin6_addr), host_ip, sizeof(host_ip))) {
                    snprintf(ip_list[count], 64, "%s", host_ip);
                    count++;
                }
            }
        }
    }

    free(pAddresses);
    return (int)count;
}

#endif /* _WIN32 */
