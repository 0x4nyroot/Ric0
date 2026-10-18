/*
 * Thread-Safe Loglama Modülü
 * log.h
 *
 * Çok iş parçacıklı (multi-threaded) mimaride konsol/hata çıktı tamponlarının
 * (stdout/stderr) birbirine karışmasını (interleaved output) önlemek için
 * global bir mutex koruması sağlar.
 */

#ifndef LOG_H
#define LOG_H

#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * log_init — Global log kilidini (mutex) başlatır.
 * Sunucu veya istemci açılışında bir kez çağrılmalıdır.
 */
void log_init(void);

/*
 * log_cleanup — Global log kilidini yok eder (destroy).
 * Uygulama kapanışında çağrılmalıdır.
 */
void log_cleanup(void);

/*
 * log_lock — Log yazma öncesi kilit alır.
 */
void log_lock(void);

/*
 * log_unlock — Log yazma sonrası kilidi serbest bırakır.
 */
void log_unlock(void);

#ifdef __cplusplus
}
#endif

#endif /* LOG_H */
