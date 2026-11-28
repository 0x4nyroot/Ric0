/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1546.003 - Event Triggered Execution: Windows WMI Event Subscription Audit Probe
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

static int probe_t1546_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s (Windows-only)", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char repo_dir[256] = {0};
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\WBEM\\CIMOM",
        "Working Directory", repo_dir, sizeof(repo_dir));
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\WBEM\\ESS");
    int repo_files = 0, repo_writable = 0;
    if (repo_dir[0] != '\0') {
        (void)rico_probe_scan_dir_directive(repo_dir, NULL, &repo_files, &repo_writable, NULL, NULL, 0);
    }
    const char *verdict = (reg_st == RICO_PATH_WRITABLE || repo_writable > 0)
        ? "WMI_REPOSITORY_OR_ESS_WRITABLE"
        : "WMI_SUBSCRIPTION_BOUNDARIES_INTACT";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1546.003\","
             "\"wbem_repo_dir\":\"%s\",\"repo_files\":%d,\"repo_writable\":%d,"
             "\"reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             repo_dir, repo_files, repo_writable,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1546.003 Windows WMI ESS/Repository audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message), "T1546.003 targets Windows WMI Event Subscription");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1546_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "wmi_event_subscription_audit", "t1546-003-wmi-subscription", ctx->telemetry_json);
}

static int probe_t1546_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1546_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1546_003 = {
    .plugin_id           = "plugin-mitre-t1546-003-wmi-subscription",
    .name                = "Event Triggered Execution: WMI Event Subscription Boundary Probe",
    .technique_id        = "T1546.003",
    .tactic              = "persistence",
    .description         = "Windows-specific atomic probe auditing WBEM CIMOM repository DAC permissions and ESS registry boundaries",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1546_003_pre_check,
    .execute             = probe_t1546_003_execute,
    .gather_evidence     = probe_t1546_003_gather_evidence,
    .cleanup             = probe_t1546_003_cleanup,
    .verify_zero_residue = probe_t1546_003_verify_zero_residue,
};
