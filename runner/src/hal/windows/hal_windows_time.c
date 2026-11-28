#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#include "hal/rico_hal_time.h"
#if defined(_WIN32)
#include <windows.h>
#else
#include "hal/win32_compat_shim.h"
#endif

uint64_t rico_hal_get_monotonic_ms(void) {
    LARGE_INTEGER freq, counter;
    if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0 && QueryPerformanceCounter(&counter)) {
        return (uint64_t)((counter.QuadPart * 1000ULL) / freq.QuadPart);
    }
    return (uint64_t)GetTickCount64();
}

void rico_hal_sleep_ms(uint32_t ms) {
    Sleep((DWORD)ms);
}

#endif /* _WIN32 */
