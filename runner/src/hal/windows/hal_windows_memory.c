#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
#include "hal/rico_hal_memory.h"
#if defined(_WIN32)
#include <windows.h>
#else
#include "hal/win32_compat_shim.h"
#endif

/**
 * Windows Memory HAL:
 * Win32 SecureZeroMemory API garanti bellek temizliği sağlar.
 * Derleyicilerin ölü kod eliminasyonu (Dead Store Elimination - DSE) ile
 * çağrıyı optimize ederek kaldırması engellenir.
 * RtlSecureZeroMemory çekirdek/donanım düzeyinde bellek temizliği gerçekleştirir.
 */

void rico_hal_memory_wipe(void *ptr, size_t len) {
    if (ptr && len > 0) {
#if defined(RtlSecureZeroMemory) || defined(_MSC_VER)
        RtlSecureZeroMemory(ptr, len);
#else
        SecureZeroMemory(ptr, len);
#endif
        /* Donanımsal bellek bariyeri (Memory Barrier) ile sıra güvencesi */
        MemoryBarrier();
    }
}

bool rico_hal_memory_is_zero(const void *ptr, size_t len) {
    if (!ptr || len == 0) return true;
    const volatile unsigned char *p = (const volatile unsigned char *)ptr;
    unsigned char acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= p[i];
    }
    return (acc == 0);
}

#endif /* _WIN32 */
