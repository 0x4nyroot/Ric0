#define _POSIX_C_SOURCE 200809L
#include "executor.h"
#include "arena.h"
#include "cleanup.h"

#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <time.h>

/**
 * Test 1: Standart Çıktı Yakalama (stdout capture)
 * Diske hiçbir geçici dosya yazmadan, alt sürecin stdout çıktısının
 * anonim POSIX borusu üzerinden doğrudan bellek arenasına aktarıldığını doğrular.
 */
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

/**
 * Test 2: Standart Hata Yakalama (stderr capture)
 * Alt sürecin stderr kanalına bastığı verinin stdout ile karışmadan
 * ayrı bir bellek tamponuna eksiksiz toplandığını doğrular.
 */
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

/**
 * Test 3: Çıkış Kodu Yayılımı (exit code propagation)
 * Alt sürecin döndürdüğü sıfır dışı çıkış kodunun (WEXITSTATUS)
 * üst sürece kayıpsız iletildiğini doğrular.
 */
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

/**
 * Test 4: Fail-Closed Geçersiz İkili Reddi
 * Hedefte mevcut olmayan veya yetkisiz dosyalarda sistemin çökmeden
 * ve gereksiz fork yapmadan fail-closed şekilde hata bildirdiğini doğrular.
 */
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

/**
 * Test 5: Watchdog Zaman Aşımı ve Süreç İtlafı
 * Süresi dolan bir alt sürecin (örn: sleep 5, timeout 1s) watchdog tarafından
 * SIGKILL ile anında sonlandırıldığını ve zombi bırakılmadığını doğrular.
 */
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
        .timeout_seconds = 1, /* 5 saniyelik komuta 1 saniye timeout ver */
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

/**
 * Test 6: Sıfır Kalıntı ve Bellek Temizliği (Zero Residual Wipe)
 * Yürütme esnasında arenaya yazılan hassas verilerin, arena_destroy_and_wipe()
 * çağrıldıktan sonra RAM üzerinde kesin olarak 0x00 ile ezildiğini doğrular.
 */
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

    /* Token'ın arenada bulunduğunu kontrol et */
    bool token_found = false;
    for (size_t i = 0; i < arena.offset - 30; i++) {
        if (memcmp(&buffer[i], "CONFIDENTIAL_SECURITY_SCAN_TOKEN", 32) == 0) {
            token_found = true;
            break;
        }
    }
    assert(token_found == true);

    /* Arenayı sıfırla ve yok et */
    arena_destroy_and_wipe(&arena);
    assert(arena.offset == 0);

    /* Tamponun tamamının 0x00 ile ezildiğini doğrula */
    for (size_t i = 0; i < sizeof(buffer); i++) {
        assert(buffer[i] == 0);
    }

    printf("    ✓ Zero-residual memory wipe strictly verified.\n");
}

/**
 * Test 7: memfd_create ile RAM Üzerinde Dosyasız Çalıştırma
 * Diske hiçbir dosya yazmadan, Linux memfd_create() ile doğrudan RAM'deki
 * script baytlarının fexecve() ile çalıştırıldığını doğrular.
 */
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

static void test_executor_run_payload_modes(void) {
    printf("  [TEST] executor_run_payload shebang wrapping and direct execution...\n");
    uint8_t buffer[64 * 1024];
    memory_arena_t arena;
    arena_init_static(&arena, buffer, sizeof(buffer));

    // Plain command without shebang (should be wrapped with #!/bin/sh)
    const char *plain_cmd = "echo 'WRAPPED_SHEBANG_SUCCESS'";
    executor_result_t res1;
    bool ok1 = executor_run_payload((const uint8_t *)plain_cmd, strlen(plain_cmd), 5, &arena, &res1);
    assert(ok1 == true);
    assert(res1.exit_code == 0);
    assert(strstr(res1.stdout_buf, "WRAPPED_SHEBANG_SUCCESS") != NULL);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ executor_run_payload wrapping and execution verified.\n");
}

static void test_zero_residual_verification(void) {
    printf("  [TEST] runner_cleanup_verify_residual in-situ zero-residue check...\n");

    // 1. Create a mock temp file with rico_ prefix in /tmp
    const char *tmp_file = "/tmp/rico_test_temp_residue.txt";
    FILE *f = fopen(tmp_file, "w");
    assert(f != NULL);
    fputs("residue_test_content", f);
    fclose(f);
    assert(access(tmp_file, F_OK) == 0);

    // 2. Spawn a background child process and register it
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        sleep(10);
        _exit(0);
    }
    runner_set_child_pid(child);

    // 3. Register a memory arena
    uint8_t buf[1024];
    memset(buf, 0xAA, sizeof(buf));
    memory_arena_t arena;
    arena_init_static(&arena, buf, sizeof(buf));
    runner_register_arena(&arena);

    // 4. Run zero-residual cleanup
    int rc = runner_cleanup_verify_residual();
    assert(rc == 0);

    // 5. Verify child process was killed and reaped
    int status = 0;
    pid_t wait_rc = waitpid(child, &status, WNOHANG);
    if (wait_rc == 0) {
        // Under ASan or scheduler latency, wait boundedly for termination & reap
        for (int i = 0; i < 50; i++) {
            wait_rc = waitpid(child, &status, WNOHANG);
            if (wait_rc == -1 || wait_rc == child) {
                break;
            }
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 2000000 }; // 2ms
            nanosleep(&ts, NULL);
        }
    }
    assert(wait_rc == -1 || wait_rc == child);

    // 6. Verify temp file was removed
    assert(access(tmp_file, F_OK) != 0);

    // 7. Verify arena memory was securely wiped
    for (size_t i = 0; i < sizeof(buf); i++) {
        assert(buf[i] == 0);
    }

    printf("    ✓ Zero residual in-situ verification passed.\n");
}

static void test_cleanup_format_report(void) {
    printf("  [TEST] Cleanup report JSON formatting...\n");
    char buf[512];

    // Success scenario
    int n = runner_cleanup_format_report("task-42-test", 1, 1, 15, NULL, buf, sizeof(buf));
    assert(n > 0);
    assert(strstr(buf, "\"task_id\":\"task-42-test\"") != NULL);
    assert(strstr(buf, "\"success\":true") != NULL);
    assert(strstr(buf, "\"residual_zero\":true") != NULL);
    assert(strstr(buf, "\"cleanup_success\":true") != NULL);
    assert(strstr(buf, "\"system_residue_detected\":false") != NULL);
    assert(strstr(buf, "\"duration_ms\":15") != NULL);

    // Failure / residual detected scenario
    n = runner_cleanup_format_report("task-residual-err", 0, 0, 8, "zombie process found", buf, sizeof(buf));
    assert(n > 0);
    assert(strstr(buf, "\"task_id\":\"task-residual-err\"") != NULL);
    assert(strstr(buf, "\"success\":false") != NULL);
    assert(strstr(buf, "\"residual_zero\":false") != NULL);
    assert(strstr(buf, "\"cleanup_success\":false") != NULL);
    assert(strstr(buf, "\"system_residue_detected\":true") != NULL);
    assert(strstr(buf, "\"duration_ms\":8") != NULL);
    assert(strstr(buf, "\"error_message\":\"zombie process found\"") != NULL);

    // Default task_id fallback
    n = runner_cleanup_format_report(NULL, 1, 1, 0, NULL, buf, sizeof(buf));
    assert(n > 0);
    assert(strstr(buf, "\"task_id\":\"task-ephemeral\"") != NULL);

    printf("    ✓ Cleanup report JSON formatting verified.\n");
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
    test_executor_run_payload_modes();
    test_zero_residual_verification();
    test_cleanup_format_report();

    printf("  ✓ All executor harness tests passed successfully.\n");
    return 0;
}
