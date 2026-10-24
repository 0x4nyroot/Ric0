#ifndef RICO_HAL_INTERFACE_H
#define RICO_HAL_INTERFACE_H

#include <stdbool.h>
#include <stddef.h>

/**
 * rico_hal_verify_local_interface_ip:
 * Yerel ağ arayüzlerini (NIC) tarayarak hedef IP'nin bu makineye ait olup olmadığını
 * doğrular.
 *
 * Dönüş:
 *   true  - Hedef IP yerel UP durumdaki bir arayüz ile eşleşti (veya loopback).
 *   false - Host IP uyuşmazlığı tespit edildi (RICO_SCOPE_ERR_HOST_MISMATCH).
 */
bool rico_hal_verify_local_interface_ip(const char *target_ip);

/**
 * rico_hal_get_interface_ips:
 * Makinedeki tüm aktif arayüzlerin IP adreslerini listeler.
 */
int rico_hal_get_interface_ips(char ip_list[][64], size_t max_ips);

#endif /* RICO_HAL_INTERFACE_H */
