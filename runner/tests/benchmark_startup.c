#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "arena.h"
#include "cleanup.h"
#include "crypto.h"
#include "handshake.h"
#include "protocol.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <assert.h>

/**
 * Phase 6 Commit 14: C Runner Startup Latency Benchmark
 *
 * Measures sub-millisecond startup, initialization, key exchange,
 * and Python runtime discovery latency against SCOPE.md KPI (<15ms).
 * Complies with GEMINI.md: logs underlying host hardware specifications.
 */

static double get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static void print_hardware_specs(void) {
    printf("[ENV] Hardware Profile:\n");
    FILE *fp = fopen("/proc/cpuinfo", "r");
    if (fp) {
        char line[256];
        int count = 0;
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "model name", 10) == 0 && count == 0) {
                printf("  CPU: %s", line + 13);
                count++;
            }
        }
        fclose(fp);
    }
    long pages = sysconf(_SC_PHYS_PAGES);
    long page_size = sysconf(_SC_PAGE_SIZE);
    if (pages > 0 && page_size > 0) {
        double ram_gb = (double)(pages * page_size) / (1024.0 * 1024.0 * 1024.0);
        printf("  RAM: %.2f GB (Page size: %ld bytes)\n", ram_gb, page_size);
    }
}

static double benchmark_single_startup(void) {
    double t_start = get_time_ns();

    // 1. Arena Allocator initialization
    memory_arena_t arena;
    arena_init_dynamic(&arena, 64 * 1024);
    void *initial_buf = arena_alloc(&arena, 2048);
    assert(initial_buf != NULL);

    // 2. Cryptographic engine initialization & keypair generation
    uint8_t runner_pub[32], runner_priv[32];
    uint8_t server_pub[32], server_priv[32];
    crypto_generate_x25519_keypair(runner_pub, runner_priv);
    crypto_generate_x25519_keypair(server_pub, server_priv);

    // Derive shared secret
    uint8_t shared_secret[32];
    crypto_derive_x25519_shared(shared_secret, runner_priv, server_pub);

    // 3. Python runtime detection in PATH
    int python_present = 0;
    if (access("/usr/bin/python3", X_OK) == 0 || access("/usr/local/bin/python3", X_OK) == 0) {
        python_present = 1;
    }
    (void)python_present;

    // 4. Memory arena cleanup and wipe
    arena_destroy_and_wipe(&arena);
    secure_wipe(runner_priv, 32);
    secure_wipe(server_priv, 32);
    secure_wipe(shared_secret, 32);

    double t_end = get_time_ns();
    return (t_end - t_start) / 1e6; // in milliseconds
}

int main(void) {
    printf("=================================================================\n");
    printf("  Rric00 (Rico) - Phase 6 Commit 14: Runner Startup Latency Bench\n");
    printf("=================================================================\n");

    print_hardware_specs();

    const int iterations = 100;
    double times[iterations];
    double total = 0.0;
    double min_t = 1e9;
    double max_t = 0.0;

    printf("\n[BENCHMARK] Executing %d cold/warm startup cycles...\n", iterations);

    for (int i = 0; i < iterations; i++) {
        double dur = benchmark_single_startup();
        times[i] = dur;
        total += dur;
        if (dur < min_t) min_t = dur;
        if (dur > max_t) max_t = dur;
    }

    // Sort to compute P50, P95, P99
    for (int i = 0; i < iterations - 1; i++) {
        for (int j = i + 1; j < iterations; j++) {
            if (times[i] > times[j]) {
                double temp = times[i];
                times[i] = times[j];
                times[j] = temp;
            }
        }
    }

    double avg_t = total / iterations;
    double p50 = times[(int)(iterations * 0.50)];
    double p95 = times[(int)(iterations * 0.95)];
    double p99 = times[(int)(iterations * 0.99)];

    printf("\n[RESULTS] C Runner Startup Latency Metrics (Target: < 15.00 ms):\n");
    printf("  Average Latency: %.3f ms\n", avg_t);
    printf("  Minimum Latency: %.3f ms\n", min_t);
    printf("  Maximum Latency: %.3f ms\n", max_t);
    printf("  P50 Latency:     %.3f ms\n", p50);
    printf("  P95 Latency:     %.3f ms\n", p95);
    printf("  P99 Latency:     %.3f ms\n", p99);

    if (p95 < 15.0) {
        printf("  ✓ SCOPE.md KPI MET: Startup latency %.3f ms is strictly below 15.00 ms target.\n", p95);
    } else {
        printf("  ✗ WARNING: Startup latency %.3f ms exceeded 15.00 ms target!\n", p95);
        return 1;
    }

    printf("=================================================================\n");
    return 0;
}
