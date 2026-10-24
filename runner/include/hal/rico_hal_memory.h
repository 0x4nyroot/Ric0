#ifndef RICO_HAL_MEMORY_H
#define RICO_HAL_MEMORY_H

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
static inline void rico_hal_secure_zero(void *ptr, size_t len) {
    if (ptr && len > 0) {
        SecureZeroMemory(ptr, len);
    }
}
#elif defined(__linux__)
#include <string.h>
#include <strings.h>
static inline void rico_hal_secure_zero(void *ptr, size_t len) {
    if (ptr && len > 0) {
#if defined(__GLIBC__) && !defined(__UCLIBC__)
        explicit_bzero(ptr, len);
#else
        volatile unsigned char *p = (volatile unsigned char *)ptr;
        while (len--) *p++ = 0;
#endif
    }
}
#else
#include <string.h>
static inline void rico_hal_secure_zero(void *ptr, size_t len) {
    if (ptr && len > 0) {
        volatile unsigned char *p = (volatile unsigned char *)ptr;
        while (len--) *p++ = 0;
    }
}
#endif

#endif /* RICO_HAL_MEMORY_H */
