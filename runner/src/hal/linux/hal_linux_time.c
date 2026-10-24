#define _POSIX_C_SOURCE 199309L
#if defined(__linux__) || !defined(_WIN32)

#include "hal/rico_hal_time.h"
#include <time.h>
#include <unistd.h>

uint64_t rico_hal_get_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
}

void rico_hal_sleep_ms(uint32_t ms) {
    struct timespec req;
    req.tv_sec = ms / 1000;
    req.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&req, NULL);
}

#endif /* __linux__ || !_WIN32 */
