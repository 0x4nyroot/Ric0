#if defined(_WIN32)
#include "hal/rico_hal_time.h"
#include <windows.h>

uint64_t rico_hal_get_monotonic_ms(void) {
    /* GetTickCount64 sistem başlangıcından bu yana geçen milisaniyeyi döner.
     * Monotoniktir; sistem saatinin ileri/geri alınmasından etkilenmez. */
    return (uint64_t)GetTickCount64();
}

void rico_hal_sleep_ms(uint32_t ms) {
    Sleep((DWORD)ms);
}

#endif /* _WIN32 */
