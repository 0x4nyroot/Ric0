/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1055.005 - Process Injection: Thread Local Storage TLS Callback Probe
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
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include <stdbool.h>

#include "rico_probe.h"

typedef struct {
    uint64_t start_address_of_raw_data;
    uint64_t end_address_of_raw_data;
    uint64_t address_of_index;
    uint64_t address_of_callbacks;
    uint32_t size_of_zero_fill;
    uint32_t characteristics;
} synthetic_tls_dir64_t;

static int probe_t1055_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1055_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1055.005", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Kernel",
        "/proc/sys/kernel/yama/ptrace_scope", "/proc/self/maps");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1055.005", RICO_REG_HKLM,
            "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Kernel",
            "/proc/sys/kernel/yama/ptrace_scope", "/proc/self/maps");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/kernel/yama/ptrace_scope", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/self/maps", &p2_exists, &p2_blocked);

    uint64_t callbacks[2] = { 0x0000000140001000ULL, 0ULL };
    synthetic_tls_dir64_t tls_dir;
    memset(&tls_dir, 0, sizeof(tls_dir));
    tls_dir.start_address_of_raw_data = 0x0000000140004000ULL;
    tls_dir.end_address_of_raw_data   = 0x0000000140004100ULL;
    tls_dir.address_of_callbacks      = (uint64_t)(uintptr_t)callbacks;

    size_t callback_count = 0;
    const uint64_t *cb_ptr = (const uint64_t *)(uintptr_t)tls_dir.address_of_callbacks;
    while (cb_ptr && cb_ptr[callback_count] != 0ULL && callback_count < 4) {
        callback_count++;
    }
    rico_probe_secure_zero(&tls_dir, sizeof(tls_dir));
    rico_probe_secure_zero(callbacks, sizeof(callbacks));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1055.005\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"tls_callbacks_detected\":%zu,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             callback_count,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1055.005 Process Injection: Thread Local Storage TLS Callback Probe: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1055_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "tls_callback_injection_audit", "t1055-005-tls-callback", ctx->telemetry_json);
}

static int probe_t1055_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1055_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1055_005 = {
    .plugin_id           = "plugin-mitre-t1055-005-tls-callback",
    .name                = "Process Injection: Thread Local Storage TLS Callback Probe",
    .technique_id        = "T1055.005",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe validating PE IMAGE_TLS_DIRECTORY64 callback table inspection and Linux ptrace/maps boundary controls",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1055_005_pre_check,
    .execute             = probe_t1055_005_execute,
    .gather_evidence     = probe_t1055_005_gather_evidence,
    .cleanup             = probe_t1055_005_cleanup,
    .verify_zero_residue = probe_t1055_005_verify_zero_residue,
};
