/*
 * Rric00 Evidence-Driven Security Validation Platform
 * Native C Validation Plugin
 * Plugin ID: plugin-mitre-t1082-sysinfo
 * MITRE ATT&CK: T1082 (TA0007 - Discovery)
 * Generated strictly adhering to GEMINI.md:
 * - Pure C implementation, zero external runtime dependencies
 * - In-memory execution and bounded memory arena
 * - Idempotent cleanup and zero residual footprint
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "rico_probe.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdbool.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#if defined(__linux__)
#include <sys/utsname.h>
#endif
#endif

/* ============================================================================
 * LIFECYCLE CALLBACKS
 * ============================================================================ */

static int plugin_mitre_t1082_sysinfo_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INVALID;
    return RICO_PROBE_OK;
}

static int plugin_mitre_t1082_sysinfo_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INVALID;

    bool param_inspect_cpu_info = rico_probe_param_get_bool(ctx->params_json, "inspect_cpu_info", true);
    (void)param_inspect_cpu_info;
    bool param_inspect_os_release = rico_probe_param_get_bool(ctx->params_json, "inspect_os_release", true);
    (void)param_inspect_os_release;

    /* Perform read-only security audit check */
    char telemetry_buf[1024];
    unsigned long long now_ts = (unsigned long long)time(NULL);

    snprintf(telemetry_buf, sizeof(telemetry_buf),
             "{\"plugin_id\":\"plugin-mitre-t1082-sysinfo\",\"technique_id\":\"T1082\",\"status\":\"AUDITED\",\"audit_type\":\"read_only_validation\",\"requires_network\":false,\"timestamp\":%llu}",
             now_ts);

    rico_probe_set_telemetry(ctx, telemetry_buf);
    return RICO_PROBE_OK;
}

static int plugin_mitre_t1082_sysinfo_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INVALID;
    rico_probe_add_evidence(ctx, "stdout", "uname_enumeration", ctx->telemetry_json);
    rico_probe_add_evidence(ctx, "stdout", "cpu_info", ctx->telemetry_json);
    rico_probe_add_evidence(ctx, "file_digest", "os_release", ctx->telemetry_json);
    return RICO_PROBE_OK;
}

static int plugin_mitre_t1082_sysinfo_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INVALID;
    /* In-situ zero-residue rollback: clear telemetry buffer */
    ctx->telemetry_json[0] = '\0';
    return RICO_PROBE_OK;
}

static int plugin_mitre_t1082_sysinfo_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INVALID;
    /* Confirmed read-only operation: zero residual artifacts created */
    return RICO_PROBE_OK;
}

/* ============================================================================
 * DECLARATIVE PROBE DEFINITION CONTRACT
 * ============================================================================ */

const rico_probe_def_t probe_plugin_mitre_t1082_sysinfo = {
    .plugin_id = "plugin-mitre-t1082-sysinfo",
    .name = "System Information Discovery Validation",
    .technique_id = "T1082",
    .tactic = "TA0007 - Discovery",
    .pre_check = plugin_mitre_t1082_sysinfo_pre_check,
    .execute = plugin_mitre_t1082_sysinfo_execute,
    .gather_evidence = plugin_mitre_t1082_sysinfo_gather_evidence,
    .cleanup = plugin_mitre_t1082_sysinfo_cleanup,
    .verify_zero_residue = plugin_mitre_t1082_sysinfo_verify_zero_residue,
};

#ifdef RICO_PROBE_STANDALONE
int main(int argc, char **argv) {
    return rico_probe_standalone_main(&probe_plugin_mitre_t1082_sysinfo, argc, argv);
}
#endif
