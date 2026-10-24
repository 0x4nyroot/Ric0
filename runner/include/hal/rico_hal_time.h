#ifndef RICO_HAL_TIME_H
#define RICO_HAL_TIME_H

#include <stdint.h>
#include <stdbool.h>

/**
 * rico_hal_get_monotonic_ms:
 * Monotonik saatten geçen süreyi milisaniye cinsinden döner.
 * Sistem saati ileri/geri değişimlerinden (NTP vb.) etkilenmez.
 */
uint64_t rico_hal_get_monotonic_ms(void);

/**
 * rico_hal_sleep_ms:
 * Belirtilen milisaniye süresi boyunca iş parçacığını uyutur.
 */
void rico_hal_sleep_ms(uint32_t ms);

#endif /* RICO_HAL_TIME_H */
