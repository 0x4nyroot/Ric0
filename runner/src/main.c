#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>

#include "arena.h"
#include "cleanup.h"
#include "executor.h"
#include "protocol.h"

/* Rric00 Ephemeral Runner Sürüm Bilgisi */
#define RICO_RUNNER_VERSION "3.0.0-phase1"

/**
 * print_usage:
 * Ephemeral Runner CLI kullanım parametrelerini ekrana basar.
 */
static void print_usage(const char *prog) {
    printf("Rric00 Ephemeral Runner — In-Situ Security Validation Probe\n");
    printf("Usage:\n");
    printf("  %s [options]\n\n", prog);
    printf("Options:\n");
    printf("  --exec <cmd> [args...]   Execute a command or plugin directly in memory harness\n");
    printf("  --timeout <seconds>      Execution timeout in seconds (default: 30)\n");
    printf("  --task-id <id>           Assigned task ID\n");
    printf("  --self-test              Execute in-memory sanity check\n");
    printf("  --version, -v            Show runner version\n");
    printf("  --help, -h               Show this help message\n");
}

int main(int argc, char *argv[]) {
    /* 1. Argüman Kontrolü */
    if (argc < 2) {
        print_usage(argv[0]);
        return 0;
    }

    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage(argv[0]);
        return 0;
    }
    if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-v") == 0) {
        printf("rico-runner %s (Musl-static, C11, Zero-Residue)\n", RICO_RUNNER_VERSION);
        return 0;
    }

    /* 2. Bounded Bellek Arenasının Tahsisi (4 MB Sabit RAM Alanı)
     * Hedef sistemde dinamik heap parçalanmasını önlemek için sabit boyutlu arena kullanılır. */
    static uint8_t arena_buffer[RUNNER_DEFAULT_ARENA_SIZE];
    memory_arena_t arena;
    arena_init_static(&arena, arena_buffer, sizeof(arena_buffer));

    /* Beklenmedik bir sinyal durumunda (SIGTERM, SIGSEGV) arenayı sıfırlamak için kaydet */
    runner_register_arena(&arena);

    /* 3. CLI Parametrelerinin Ayrıştırılması */
    unsigned int timeout_seconds = EXECUTOR_DEFAULT_TIMEOUT;
    const char *task_id = "task-ephemeral-local";
    int exec_index = -1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            timeout_seconds = (unsigned int)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--task-id") == 0 && i + 1 < argc) {
            task_id = argv[++i];
        } else if (strcmp(argv[i], "--self-test") == 0) {
            /* Kendi kendine test modu: Bellek tahsisi ve arena bütünlüğünü doğrular */
            printf("[INFO] Running in-situ self-test...\n");
            void *p = arena_alloc(&arena, 128);
            if (!p) {
                fprintf(stderr, "[ERROR] Self-test failed: arena allocation\n");
                arena_destroy_and_wipe(&arena);
                return 1;
            }
            printf("[INFO] Self-test passed. Wiping arena and exiting cleanly.\n");
            arena_destroy_and_wipe(&arena);
            return 0;
        } else if (strcmp(argv[i], "--exec") == 0 && i + 1 < argc) {
            exec_index = i + 1;
            break;
        }
    }

    /* 4. POSIX Watchdog ve Sinyal Yakalayıcıların Kurulması (5s güvenlik payı) */
    runner_setup_watchdog(timeout_seconds + 5);

    /* 5. Komut veya Eklentinin Güvenli Kovan İçinde Yürütülmesi */
    if (exec_index != -1) {
        char *exec_argv[EXECUTOR_MAX_ARGS];
        int exec_argc = 0;
        for (int i = exec_index; i < argc && exec_argc < EXECUTOR_MAX_ARGS - 1; i++) {
            exec_argv[exec_argc++] = argv[i];
        }
        exec_argv[exec_argc] = NULL;

        executor_params_t params = {
            .executable = exec_argv[0],
            .argv = exec_argv,
            .envp = NULL,
            .timeout_seconds = timeout_seconds,
            .max_output_bytes = 0 /* Varsayılan 1MB limit */
        };

        executor_result_t result;
        printf("[INFO] Task [%s]: Executing '%s' (timeout: %us)...\n", task_id, params.executable, timeout_seconds);

        /* fork + execve + in-memory pipes ile çalıştırma */
        bool ok = executor_run(&params, &arena, &result);
        if (!ok) {
            fprintf(stderr, "[ERROR] Execution failed: %s (timed_out=%d)\n", result.error_message, result.timed_out);
            alarm(0);
            arena_destroy_and_wipe(&arena);
            return 1;
        }

        /* Yürütme ve telemetri sonuçlarını ekrana yazdır */
        printf("[RESULT] Exit Code: %d, Signal: %d, Timed Out: %s\n",
               result.exit_code, result.term_signal, result.timed_out ? "true" : "false");
        if (result.stdout_len > 0) {
            printf("[STDOUT (%zu bytes)]:\n%s\n", result.stdout_len, result.stdout_buf);
        }
        if (result.stderr_len > 0) {
            fprintf(stderr, "[STDERR (%zu bytes)]:\n%s\n", result.stderr_len, result.stderr_buf);
        }

        int exit_code = result.exit_code;
        alarm(0);

        /* 6. Sıfır Kalıntı İlkesi: Çıkmadan önce tüm RAM tamponlarını sıfırla */
        arena_destroy_and_wipe(&arena);
        return exit_code;
    }

    /* Çalıştırılacak komut belirtilmediyse temiz çıkış yap */
    alarm(0);
    arena_destroy_and_wipe(&arena);
    return 0;
}
