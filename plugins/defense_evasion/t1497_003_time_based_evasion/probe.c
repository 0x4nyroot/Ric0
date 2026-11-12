/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1497.003 - Time-Based Evasion Sleep Acceleration Canary Probe
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <stdbool.h>

#if defined(_WIN32)
#include <windows.h>
#endif

#include "rico_probe.h"

static int probe_t1497_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1497_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    uint64_t t_start = rico_probe_now_ms();
#if defined(_WIN32)
    Sleep(2);
#else
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 2000000L }; /* 2 ms */
    nanosleep(&ts, NULL);
#endif
    uint64_t t_end = rico_probe_now_ms();
    uint64_t delta_ms = (t_end >= t_start) ? (t_end - t_start) : 0;
    bool sleep_accelerated = (delta_ms == 0);
    const char *verdict = sleep_accelerated ? "SLEEP_ACCELERATION_DETECTED" : "MONOTONIC_SLEEP_CONSISTENT";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1497.003\",\"requested_sleep_ms\":2,\"measured_delta_ms\":%llu,\"sleep_accelerated\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned long long)delta_ms,
             sleep_accelerated ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1497.003 validation probe completed: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1497_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "time_based_evasion_audit", "t1497-003-time-audit", ctx->telemetry_json);
}

static int probe_t1497_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1497_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1497_003 = {
    .plugin_id           = "plugin-mitre-t1497-003-time-evasion",
    .name                = "Time-Based Evasion Sleep Acceleration Canary Probe",
    .technique_id        = "T1497.003",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe measuring monotonic clock delta across a bounded micro-sleep to detect sandbox time acceleration",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1497_003_pre_check,
    .execute             = probe_t1497_003_execute,
    .gather_evidence     = probe_t1497_003_gather_evidence,
    .cleanup             = probe_t1497_003_cleanup,
    .verify_zero_residue = probe_t1497_003_verify_zero_residue,
};
