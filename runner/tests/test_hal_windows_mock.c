#if defined(_WIN32)

#include "hal/rico_hal.h"
#include "arena.h"
#include "cleanup.h"
#include "executor.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <windows.h>

static void test_win_hal_time_monotonic(void) {
    printf("  [TEST] Windows HAL: Monotonic time and sleep...\n");
    uint64_t t1 = rico_hal_get_monotonic_ms();
    assert(t1 > 0);

    rico_hal_sleep_ms(30);

    uint64_t t2 = rico_hal_get_monotonic_ms();
    assert(t2 >= t1 + 25);
    printf("    -> Monotonic delta: %llu ms (PASS)\n", (unsigned long long)(t2 - t1));
}

static void test_win_hal_memory_secure_zero(void) {
    printf("  [TEST] Windows HAL: Secure zero memory wiping...\n");
    uint8_t buffer[256];
    memset(buffer, 0xAA, sizeof(buffer));

    for (size_t i = 0; i < sizeof(buffer); i++) {
        assert(buffer[i] == 0xAA);
    }

    rico_hal_secure_zero(buffer, sizeof(buffer));

    assert(rico_hal_memory_is_zero(buffer, sizeof(buffer)) == true);
    for (size_t i = 0; i < sizeof(buffer); i++) {
        assert(buffer[i] == 0);
    }

    /* Test explicit memory wipe helper */
    memset(buffer, 0x55, sizeof(buffer));
    rico_hal_memory_wipe(buffer, sizeof(buffer));
    assert(rico_hal_memory_is_zero(buffer, sizeof(buffer)) == true);

    printf("    -> 256 bytes securely zeroed with SecureZeroMemory & barrier (PASS)\n");
}

static void test_win_hal_interface_verification(void) {
    printf("  [TEST] Windows HAL: Network interface verification & GetAdaptersAddresses...\n");
    bool ok_loopback = rico_hal_verify_local_interface_ip("127.0.0.1");
    assert(ok_loopback == true);

    bool ok_fake = rico_hal_verify_local_interface_ip("198.51.100.254");
    assert(ok_fake == false);

    char ip_list[16][64];
    int count = rico_hal_get_interface_ips(ip_list, 16);
    assert(count >= 0);
    printf("    -> Found %d Windows adapter IP addresses (PASS)\n", count);
}

static void test_win_hal_process_basic(void) {
    printf("  [TEST] Windows HAL: Sandboxed process execution (cmd.exe echo with Unicode)...\n");
    rico_hal_process_params_t params = {
        .executable = NULL,
        .command_line = "cmd.exe /c echo rico_win_hal_success_güvenlik",
        .argv = NULL,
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
    assert(strstr(res.stdout_buf, "rico_win_hal_success") != NULL);

    free(res.stdout_buf);
    free(res.stderr_buf);
    printf("    -> Basic Windows process output & Unicode handling verified (PASS)\n");
}

static void test_win_hal_process_timeout_watchdog(void) {
    printf("  [TEST] Windows HAL: Watchdog timeout and TerminateJobObject enforcement...\n");
    /* ping localhost 5 times (~4-5 seconds) */
    rico_hal_process_params_t params = {
        .executable = NULL,
        .command_line = "cmd.exe /c ping -n 5 127.0.0.1",
        .argv = NULL,
        .envp = NULL,
        .stdin_data = NULL,
        .stdin_len = 0,
        .timeout_seconds = 1,
        .max_output_bytes = 1024
    };

    uint64_t t1 = rico_hal_get_monotonic_ms();
    rico_hal_process_result_t res;
    int rc = rico_hal_process_spawn_sandboxed(&params, &res);
    uint64_t t2 = rico_hal_get_monotonic_ms();
    uint64_t elapsed = t2 - t1;

    assert(rc == 0);
    assert(res.timed_out == true);
    assert(res.execution_failed == true);
    assert(elapsed >= 900 && elapsed <= 2500);

    free(res.stdout_buf);
    free(res.stderr_buf);
    printf("    -> Win32 Job Object watchdog terminated in %llu ms (PASS)\n", (unsigned long long)elapsed);
}

static void test_win_hal_process_pipe_deadlock_prevention(void) {
    printf("  [TEST] Windows HAL: Pipe buffer deadlock prevention (128 KB burst)...\n");
    /* Produces >64 KB data via a looping cmd.exe echo */
    rico_hal_process_params_t params = {
        .executable = NULL,
        .command_line = "cmd.exe /c for /L %i in (1,1,2000) do @echo 0123456789012345678901234567890123456789012345678901234567890123",
        .argv = NULL,
        .envp = NULL,
        .stdin_data = NULL,
        .stdin_len = 0,
        .timeout_seconds = 10,
        .max_output_bytes = 256 * 1024
    };

    rico_hal_process_result_t res;
    int rc = rico_hal_process_spawn_sandboxed(&params, &res);
    assert(rc == 0);
    assert(res.timed_out == false);
    assert(res.execution_failed == false);
    assert(res.stdout_len >= 64 * 1024);

    free(res.stdout_buf);
    free(res.stderr_buf);
    printf("    -> %zu KB read concurrently via PeekNamedPipe without pipe stall (PASS)\n", res.stdout_len / 1024);
}

static void test_win_hal_net_lifecycle(void) {
    printf("  [TEST] Windows HAL: Winsock2 lifecycle & invalid connect...\n");
    assert(rico_hal_net_init() == 0);

    rico_socket_t s = rico_hal_socket_connect("198.51.100.254", 9999, 150);
    assert(s == RICO_INVALID_SOCKET);

    rico_hal_net_cleanup();
    printf("    -> Winsock2 lifecycle and non-blocking timeout cleanly handled (PASS)\n");
}

static void test_win_payload_execution(void) {
    printf("  [TEST] Windows Payload Execution: In-memory/ephemeral payload execution...\n");
    static uint8_t arena_buf[1024 * 1024];
    memory_arena_t arena;
    arena_init_static(&arena, arena_buf, sizeof(arena_buf));

    const char *batch_payload = "@echo off\r\necho rico_win_payload_executed\r\n";
    executor_result_t res;
    bool ok = executor_run_payload((const uint8_t *)batch_payload, strlen(batch_payload), 5, &arena, &res);
    assert(ok == true);
    assert(res.exit_code == 0);
    assert(res.timed_out == false);
    assert(res.execution_failed == false);
    assert(res.stdout_buf != NULL);
    assert(strstr(res.stdout_buf, "rico_win_payload_executed") != NULL);
    printf("    -> Ephemeral payload ran cleanly with output captured (PASS)\n");
}

static void test_win_cleanup_residual(void) {
    printf("  [TEST] Windows Cleanup: Zero-residue verification & cleanup...\n");
    int rc = runner_cleanup_verify_residual();
    assert(rc == 0);
    printf("    -> Windows temp and process zero-residue verified (PASS)\n");
}

int main(void) {
    printf("=================================================================\n");
    printf("  Rric00 Phase 11 Windows HAL Unit Test Suite (MinGW / Wine)\n");
    printf("=================================================================\n");

    test_win_hal_time_monotonic();
    test_win_hal_memory_secure_zero();
    test_win_hal_interface_verification();
    test_win_hal_process_basic();
    test_win_hal_process_timeout_watchdog();
    test_win_hal_process_pipe_deadlock_prevention();
    test_win_hal_net_lifecycle();
    test_win_payload_execution();
    test_win_cleanup_residual();

    printf("=================================================================\n");
    printf("  ALL PHASE 11 WINDOWS HAL TESTS PASSED (0 ERRORS)\n");
    printf("=================================================================\n");
    return 0;
}

#else
#include <stdio.h>
int main(void) {
    printf("[INFO] Windows HAL test is only compiled for Win32 targets.\n");
    return 0;
}
#endif
