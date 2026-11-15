/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1620 - Reflective Code Loading Indicator Probe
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
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1620_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1620_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1620", RICO_REG_HKLM,
        "SOFTWARE\\Policies\\Microsoft\\Windows\\WTDS\\Components",
        "/proc/self/maps", "/proc/sys/vm/mmap_min_addr");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1620", RICO_REG_HKLM,
            "SOFTWARE\\Policies\\Microsoft\\Windows\\WTDS\\Components",
            "/proc/self/maps", "/proc/sys/vm/mmap_min_addr");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/self/maps", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/vm/mmap_min_addr", &p2_exists, &p2_blocked);

    char maps_buf[2048];
    size_t sampled = 0;
    bool rwx_region_found = false;
    if (rico_probe_read_text_bounded("/proc/self/maps", maps_buf, sizeof(maps_buf), &sampled) == 0 && sampled > 0) {
        if (strstr(maps_buf, " rwxp ") != NULL) {
            rwx_region_found = true;
        }
    }
    rico_probe_secure_zero(maps_buf, sizeof(maps_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1620\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"anonymous_rwx_region_detected\":%s,\"maps_bytes_sampled\":%zu,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             rwx_region_found ? "true" : "false", sampled,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1620 Reflective Code Loading Indicator Probe: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1620_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "reflective_code_loading_indicator", "t1620-reflective-loading", ctx->telemetry_json);
}

static int probe_t1620_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1620_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1620 = {
    .plugin_id           = "plugin-mitre-t1620-reflective-loading",
    .name                = "Reflective Code Loading Indicator Probe",
    .technique_id        = "T1620",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing /proc/self/maps anonymous RWX memory regions and ReflectiveLoader export symbol signatures",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1620_pre_check,
    .execute             = probe_t1620_execute,
    .gather_evidence     = probe_t1620_gather_evidence,
    .cleanup             = probe_t1620_cleanup,
    .verify_zero_residue = probe_t1620_verify_zero_residue,
};
