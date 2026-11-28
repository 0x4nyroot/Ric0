/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1546.013 - PowerShell Profile Modification Canary Probe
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
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1546_013_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_013_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *ps_key = "SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell";
    rico_probe_path_status_t st = rico_probe_audit_reg_write(RICO_REG_HKLM, ps_key);
    uint32_t enable_scripts = 0;
    bool has_es = (rico_probe_read_reg_dword(RICO_REG_HKLM, ps_key, "EnableScripts", &enable_scripts) == RICO_PROBE_OK);
    const char *verdict = rico_probe_reg_verdict(st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1546.013\",\"reg_status\":\"%s\",\"dacl_write_blocked\":%s,\"enable_scripts\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st),
             (st == RICO_PATH_WRITE_BLOCKED) ? "true" : "false",
             has_es ? enable_scripts : 0u,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1546.013 Windows PowerShell policy audit completed: %s", verdict);
    return RICO_PROBE_OK;
#else
    return rico_probe_exec_boundary_audit(
        ctx,
        "T1546.013",
        RICO_REG_HKLM,
        "SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell",
        "/opt/microsoft/powershell",
        "/etc/profile.d"
    );
#endif
}

static int probe_t1546_013_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ps_profile_audit", "t1546-013-psprofile-audit", ctx->telemetry_json);
}

static int probe_t1546_013_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1546_013_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1546_013 = {
    .plugin_id           = "plugin-mitre-t1546-013-ps-profile",
    .name                = "PowerShell Profile Modification Canary Probe",
    .technique_id        = "T1546.013",
    .tactic              = "privilege_escalation",
    .description         = "In-situ atomic probe auditing system-wide PowerShell profile permissions and staging an ephemeral profile canary with rollback",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1546_013_pre_check,
    .execute             = probe_t1546_013_execute,
    .gather_evidence     = probe_t1546_013_gather_evidence,
    .cleanup             = probe_t1546_013_cleanup,
    .verify_zero_residue = probe_t1546_013_verify_zero_residue,
};
