#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "hal/rico_hal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <unistd.h>

static void test_hal_time_monotonic(void) {
    printf("  [TEST] Linux HAL: Monotonic time and sleep...\n");
    uint64_t t1 = rico_hal_get_monotonic_ms();
    assert(t1 > 0);

    rico_hal_sleep_ms(30);

    uint64_t t2 = rico_hal_get_monotonic_ms();
    assert(t2 >= t1 + 25); // En az 25 ms geçmiş olmalı
    printf("    -> Monotonic delta: %llu ms (PASS)\n", (unsigned long long)(t2 - t1));
}

static void test_hal_memory_secure_zero(void) {
    printf("  [TEST] Linux HAL: Secure zero memory wiping...\n");
    uint8_t buffer[256];
    memset(buffer, 0xAA, sizeof(buffer));

    // Doğrula ki 0xAA dolu
    for (size_t i = 0; i < sizeof(buffer); i++) {
        assert(buffer[i] == 0xAA);
    }

    rico_hal_secure_zero(buffer, sizeof(buffer));

    // Sıfırlandığını doğrula
    for (size_t i = 0; i < sizeof(buffer); i++) {
        assert(buffer[i] == 0);
    }
    printf("    -> 256 bytes securely zeroed (PASS)\n");
}

static void test_hal_interface_verification(void) {
    printf("  [TEST] Linux HAL: Network interface verification & IP enumeration...\n");
    // Loopback IP her zaman yerel makinede mevcuttur
    bool ok_loopback = rico_hal_verify_local_interface_ip("127.0.0.1");
    assert(ok_loopback == true);

    // TEST-NET-2 sahte IP yerel arayüzlerle uyuşmamalıdır
    bool ok_fake = rico_hal_verify_local_interface_ip("198.51.100.254");
    assert(ok_fake == false);

    char ip_list[16][64];
    int count = rico_hal_get_interface_ips(ip_list, 16);
    assert(count > 0);
    printf("    -> Found %d local IP addresses (PASS)\n", count);
}

static void test_hal_process_basic(void) {
    printf("  [TEST] Linux HAL: Sandboxed process execution (basic echo)...\n");
    char *argv[] = {"/bin/echo", "rico_hal_success", NULL};
    rico_hal_process_params_t params = {
        .executable = "/bin/echo",
        .argv = argv,
        .envp = NULL,
        .stdin_data = NULL,
        .stdin_len = 0,
        .timeout_seconds = 5,
        .max_output_bytes = 1024
    };

    rico_hal_process_result_t res;
    int rc = rico_hal_process_spawn_sandboxed(&params, &res);
    assert(rc == 0);
    assert(res.exit_code == 0);
    assert(res.timed_out == false);
    assert(res.execution_failed == false);
    assert(res.stdout_buf != NULL);
    assert(strstr(res.stdout_buf, "rico_hal_success") != NULL);

    free(res.stdout_buf);
    free(res.stderr_buf);
    printf("    -> Basic process output verified (PASS)\n");
}

static void test_hal_process_timeout_watchdog(void) {
    printf("  [TEST] Linux HAL: Watchdog timeout and SIGKILL enforcement...\n");
    char *argv[] = {"/bin/sleep", "5", NULL};
    rico_hal_process_params_t params = {
        .executable = "/bin/sleep",
        .argv = argv,
        .envp = NULL,
        .stdin_data = NULL,
        .stdin_len = 0,
        .timeout_seconds = 1, // 1 saniye sonra watchdog devreye girmeli
        .max_output_bytes = 1024
    };

    uint64_t t1 = rico_hal_get_monotonic_ms();
    rico_hal_process_result_t res;
    int rc = rico_hal_process_spawn_sandboxed(&params, &res);
    uint64_t elapsed = rico_hal_get_monotonic_ms() - t1;

    assert(rc == 0);
    assert(res.timed_out == true);
    assert(elapsed >= 950 && elapsed <= 2500); // 1 sn civarında öldürülmüş olmalı

    free(res.stdout_buf);
    free(res.stderr_buf);
    printf("    -> Watchdog killed process in %llu ms (PASS)\n", (unsigned long long)elapsed);
}

static void test_hal_process_buffer_deadlock_burst(void) {
    printf("  [TEST] Linux HAL: Pipe buffer deadlock prevention (128 KB burst)...\n");
    // Linux varsayılan pipe kapasitesi 64 KB'dir. 128 KB veri yazıp deadlock olmadığını teyit et.
    char *argv[] = {"/bin/sh", "-c", "head -c 131072 /dev/zero | tr '\\0' 'A'", NULL};
    rico_hal_process_params_t params = {
        .executable = "/bin/sh",
        .argv = argv,
        .envp = NULL,
        .stdin_data = NULL,
        .stdin_len = 0,
        .timeout_seconds = 5,
        .max_output_bytes = 256 * 1024 // 256 KB RAM tamponu
    };

    rico_hal_process_result_t res;
    int rc = rico_hal_process_spawn_sandboxed(&params, &res);
    assert(rc == 0);
    assert(res.exit_code == 0);
    assert(res.timed_out == false);
    assert(res.stdout_len >= 131072);

    free(res.stdout_buf);
    free(res.stderr_buf);
    printf("    -> 128 KB read concurrently without pipe stall (PASS)\n");
}

static void test_hal_net_lifecycle(void) {
    printf("  [TEST] Linux HAL: Network lifecycle & invalid connect...\n");
    assert(rico_hal_net_init() == 0);

    // Kapsam dışı veya kapalı porta bağlanma denemesi (timeout ile fail etmeli)
    rico_socket_t s = rico_hal_socket_connect("127.0.0.1", 1, 100);
    assert(s == RICO_INVALID_SOCKET);

    rico_hal_net_cleanup();
    printf("    -> Network failure cleanly handled (PASS)\n");
}

int main(void) {
    printf("=================================================================\n");
    printf("  Rric00 (Rico) - Phase 11 Linux HAL Unit Tests (ASan/UBSan)\n");
    printf("=================================================================\n");

    test_hal_time_monotonic();
    test_hal_memory_secure_zero();
    test_hal_interface_verification();
    test_hal_process_basic();
    test_hal_process_timeout_watchdog();
    test_hal_process_buffer_deadlock_burst();
    test_hal_net_lifecycle();

    printf("=================================================================\n");
    printf("  ALL PHASE 11 LINUX HAL TESTS PASSED (0 ERRORS)\n");
    printf("=================================================================\n");
    return 0;
}
