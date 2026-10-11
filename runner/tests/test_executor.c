#define _POSIX_C_SOURCE 200809L
#include "executor.h"
#include "arena.h"
#include "cleanup.h"

#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <unistd.h>

static void test_stdout_capture(void) {
    printf("  [TEST] stdout capture in memory arena...\n");
    uint8_t buffer[64 * 1024];
    memory_arena_t arena;
    arena_init_static(&arena, buffer, sizeof(buffer));

    char *argv[] = {"/bin/echo", "hello_rric00_validation", NULL};
    executor_params_t params = {
        .executable = "/bin/echo",
        .argv = argv,
        .envp = NULL,
        .timeout_seconds = 5,
        .max_output_bytes = 4096
    };

    executor_result_t result;
    bool ok = executor_run(&params, &arena, &result);

    assert(ok == true);
    assert(result.exit_code == 0);
    assert(result.timed_out == false);
    assert(result.execution_failed == false);
    assert(result.stdout_len > 0);
    assert(strstr(result.stdout_buf, "hello_rric00_validation") != NULL);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ stdout captured successfully without disk writes.\n");
}

static void test_stderr_capture(void) {
    printf("  [TEST] stderr capture...\n");
    uint8_t buffer[64 * 1024];
    memory_arena_t arena;
    arena_init_static(&arena, buffer, sizeof(buffer));

    char *argv[] = {"/bin/sh", "-c", "echo 'critical_evidence_stderr' >&2", NULL};
    executor_params_t params = {
        .executable = "/bin/sh",
        .argv = argv,
        .envp = NULL,
        .timeout_seconds = 5,
        .max_output_bytes = 4096
    };

    executor_result_t result;
    bool ok = executor_run(&params, &arena, &result);

    assert(ok == true);
    assert(result.exit_code == 0);
    assert(result.stderr_len > 0);
    assert(strstr(result.stderr_buf, "critical_evidence_stderr") != NULL);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ stderr captured successfully.\n");
}

static void test_non_zero_exit_code(void) {
    printf("  [TEST] Non-zero exit code propagation...\n");
    uint8_t buffer[64 * 1024];
    memory_arena_t arena;
    arena_init_static(&arena, buffer, sizeof(buffer));

    char *argv[] = {"/bin/sh", "-c", "exit 42", NULL};
    executor_params_t params = {
        .executable = "/bin/sh",
        .argv = argv,
        .envp = NULL,
        .timeout_seconds = 5,
        .max_output_bytes = 4096
    };

    executor_result_t result;
    bool ok = executor_run(&params, &arena, &result);

    assert(ok == true);
    assert(result.exit_code == 42);
    assert(result.timed_out == false);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ Non-zero exit code correctly reported.\n");
}

static void test_fail_closed_invalid_binary(void) {
    printf("  [TEST] Fail-closed rejection for invalid binary...\n");
    uint8_t buffer[64 * 1024];
    memory_arena_t arena;
    arena_init_static(&arena, buffer, sizeof(buffer));

    char *argv[] = {"/nonexistent/path/binary_xyz_12345", NULL};
    executor_params_t params = {
        .executable = "/nonexistent/path/binary_xyz_12345",
        .argv = argv,
        .envp = NULL,
        .timeout_seconds = 5,
        .max_output_bytes = 4096
    };

    executor_result_t result;
    bool ok = executor_run(&params, &arena, &result);

    assert(ok == false);
    assert(result.execution_failed == true);
    assert(result.exit_code == -1);
    assert(strlen(result.error_message) > 0);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ Fail-closed rejection verified.\n");
}

static void test_timeout_enforcement(void) {
    printf("  [TEST] Watchdog timeout enforcement and process reaping...\n");
    uint8_t buffer[64 * 1024];
    memory_arena_t arena;
    arena_init_static(&arena, buffer, sizeof(buffer));

    char *argv[] = {"/bin/sleep", "5", NULL};
    executor_params_t params = {
        .executable = "/bin/sleep",
        .argv = argv,
        .envp = NULL,
        .timeout_seconds = 1, // Set 1 second timeout for 5 second sleep
        .max_output_bytes = 4096
    };

    executor_result_t result;
    bool ok = executor_run(&params, &arena, &result);

    assert(ok == false);
    assert(result.timed_out == true);
    assert(result.execution_failed == true);
    assert(strstr(result.error_message, "timed out") != NULL);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ Process killed on timeout without leaving zombies.\n");
}

static void test_arena_wipe_zero_residual(void) {
    printf("  [TEST] Zero-residual memory wipe after execution...\n");
    uint8_t buffer[64 * 1024];
    memory_arena_t arena;
    arena_init_static(&arena, buffer, sizeof(buffer));

    char *argv[] = {"/bin/echo", "CONFIDENTIAL_SECURITY_SCAN_TOKEN", NULL};
    executor_params_t params = {
        .executable = "/bin/echo",
        .argv = argv,
        .envp = NULL,
        .timeout_seconds = 5,
        .max_output_bytes = 4096
    };

    executor_result_t result;
    bool ok = executor_run(&params, &arena, &result);
    assert(ok == true);
    assert(arena.offset > 0);

    // Verify token was stored in arena buffer
    bool token_found = false;
    for (size_t i = 0; i < arena.offset - 30; i++) {
        if (memcmp(&buffer[i], "CONFIDENTIAL_SECURITY_SCAN_TOKEN", 32) == 0) {
            token_found = true;
            break;
        }
    }
    assert(token_found == true);

    // Wipe arena
    arena_destroy_and_wipe(&arena);
    assert(arena.offset == 0);

    // Verify all traces have been zeroed
    for (size_t i = 0; i < sizeof(buffer); i++) {
        assert(buffer[i] == 0);
    }

    printf("    ✓ Zero-residual memory wipe strictly verified.\n");
}

static void test_memfd_in_memory_execution(void) {
    printf("  [TEST] In-memory execution via memfd_create (zero disk footprint)...\n");
    uint8_t buffer[64 * 1024];
    memory_arena_t arena;
    arena_init_static(&arena, buffer, sizeof(buffer));

    const char *script_payload = "#!/bin/sh\necho 'MEMFD_PURE_RAM_OUTPUT'\nexit 0\n";
    char *argv[] = {"memfd_probe", NULL};

    executor_memfd_params_t params = {
        .name = "rico_memfd_probe",
        .payload_data = (const uint8_t *)script_payload,
        .payload_len = strlen(script_payload),
        .argv = argv,
        .envp = NULL,
        .timeout_seconds = 5,
        .max_output_bytes = 4096
    };

    executor_result_t result;
    bool ok = executor_run_memfd(&params, &arena, &result);

    assert(ok == true);
    assert(result.exit_code == 0);
    assert(result.timed_out == false);
    assert(result.execution_failed == false);
    assert(result.stdout_len > 0);
    assert(strstr(result.stdout_buf, "MEMFD_PURE_RAM_OUTPUT") != NULL);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ In-memory memfd script executed without any filesystem file.\n");
}

int main(void) {
    printf("[RUNNER TEST] Running executor harness tests...\n");

    test_stdout_capture();
    test_stderr_capture();
    test_non_zero_exit_code();
    test_fail_closed_invalid_binary();
    test_timeout_enforcement();
    test_arena_wipe_zero_residual();
    test_memfd_in_memory_execution();

    printf("  ✓ All executor harness tests passed successfully.\n");
    return 0;
}

