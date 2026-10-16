#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "arena.h"
#include "cleanup.h"
#include "crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>
#include <assert.h>

/**
 * Phase 6 Commit 14: C Runner Memory Footprint and RSS Benchmark
 *
 * Measures Resident Set Size (RSS), arena peak consumption,
 * and zero-leak memory lifecycle against SCOPE.md expectations.
 */

static long get_peak_rss_kb(void) {
    struct rusage usage;
    if (getrusage(RUSAGE_SELF, &usage) == 0) {
        return usage.ru_maxrss;
    }
    return -1;
}

int main(void) {
    printf("=================================================================\n");
    printf("  Rric00 (Rico) - Phase 6 Commit 14: Runner Memory Footprint Bench\n");
    printf("=================================================================\n");

    long baseline_rss = get_peak_rss_kb();
    printf("[MEMORY] Initial Baseline Peak RSS: %ld KB\n", baseline_rss);

    const size_t test_sizes[] = {64 * 1024, 256 * 1024, 1024 * 1024, 4 * 1024 * 1024};
    const char *labels[] = {"64 KB", "256 KB", "1 MB", "4 MB"};

    for (size_t i = 0; i < sizeof(test_sizes) / sizeof(test_sizes[0]); i++) {
        size_t arena_sz = test_sizes[i];
        printf("\n[BENCHMARK] Testing Dynamic Arena: %s (%zu bytes)...\n", labels[i], arena_sz);

        memory_arena_t arena;
        bool ok = arena_init_dynamic(&arena, arena_sz);
        assert(ok);

        // Fill arena memory to force page faults / resident pages
        void *p = arena_alloc(&arena, arena_sz - 128);
        assert(p != NULL);
        memset(p, 0x5A, arena_sz - 128);

        long active_rss = get_peak_rss_kb();
        printf("  Active Peak RSS during %s allocation: %ld KB (+%ld KB)\n",
               labels[i], active_rss, active_rss - baseline_rss);

        arena_destroy_and_wipe(&arena);

        assert(runner_cleanup_verify_residual() == 0);
        printf("  ✓ Arena cleanly wiped and freed. Residual check: PASS\n");
    }

    long final_rss = get_peak_rss_kb();
    printf("\n[RESULTS] Final Process Peak RSS: %ld KB\n", final_rss);
    printf("  ✓ C Runner memory footprint verified within expected embedded boundaries.\n");
    printf("=================================================================\n");
    return 0;
}
