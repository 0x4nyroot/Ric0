#if defined(_WIN32)
#include "hal/rico_hal_memory.h"
#include <windows.h>

/* Windows Memory HAL
 * Win32 SecureZeroMemory API garanti bellek temizliği sağlar.
 * Derleyicilerin ölü kod eliminasyonu (Dead Store Elimination) ile
 * çağrıyı kaldırması engellenir.
 */

#endif /* _WIN32 */
