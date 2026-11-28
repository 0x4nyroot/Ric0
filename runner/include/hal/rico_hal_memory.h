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
#include <stdbool.h>

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include "hal/win32_compat_shim.h"
#endif
static inline void rico_hal_secure_zero(void *ptr, size_t len) {
    if (ptr && len > 0) {
        SecureZeroMemory(ptr, len);
    }
}
void rico_hal_memory_wipe(void *ptr, size_t len);
bool rico_hal_memory_is_zero(const void *ptr, size_t len);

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
static inline void rico_hal_memory_wipe(void *ptr, size_t len) {
    rico_hal_secure_zero(ptr, len);
}
static inline bool rico_hal_memory_is_zero(const void *ptr, size_t len) {
    if (!ptr || len == 0) return true;
    const volatile unsigned char *p = (const volatile unsigned char *)ptr;
    unsigned char acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= p[i];
    }
    return (acc == 0);
}
#else
#include <string.h>
static inline void rico_hal_secure_zero(void *ptr, size_t len) {
    if (ptr && len > 0) {
        volatile unsigned char *p = (volatile unsigned char *)ptr;
        while (len--) *p++ = 0;
    }
}
static inline void rico_hal_memory_wipe(void *ptr, size_t len) {
    rico_hal_secure_zero(ptr, len);
}
static inline bool rico_hal_memory_is_zero(const void *ptr, size_t len) {
    if (!ptr || len == 0) return true;
    const volatile unsigned char *p = (const volatile unsigned char *)ptr;
    unsigned char acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= p[i];
    }
    return (acc == 0);
}
#endif

#endif /* RICO_HAL_MEMORY_H */
