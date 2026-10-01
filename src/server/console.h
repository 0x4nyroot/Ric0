/*
 * Operatör Konsol Arayüzü (Lobby + Session Etkileşimi)
 * console.h
 *
 * V2-1.3 — Operatör konsol döngüsü ve komut yürütme API'si.
 * Sunucu ana iş parçacığında (main thread) çalışır, operatörden
 * komutları kabul eder ve bağlı oturumları yönetir.
 */

#ifndef CONSOLE_H
#define CONSOLE_H

#include <stdint.h>

/*
 * console_run:
 *   Operatör konsolunun ana döngüsünü (Lobby) başlatır.
 *   Operatör 'exit' komutu girene veya stdin sonlanana (EOF) kadar
 *   kullanıcıdan komut okumaya ve yürütmeye devam eder.
 */
void console_run(void);

#endif /* CONSOLE_H */
