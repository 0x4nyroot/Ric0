#ifndef RICO_HAL_MEMORY_H
#define RICO_HAL_MEMORY_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#include <windows.h>
static inline void rico_hal_secure_zero(void *ptr, size_t len) {
    if (ptr && len > 0) {
        SecureZeroMemory(ptr, len);
    }
}
#elif defined(__linux__)
#include <string.h>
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
