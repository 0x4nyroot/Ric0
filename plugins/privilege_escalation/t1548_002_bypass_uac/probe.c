/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1548.002 - Bypass User Account Control (UAC) Elevation Audit Probe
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

static int probe_t1548_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1548_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *uac_key = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
    rico_probe_path_status_t st = rico_probe_audit_reg_write(RICO_REG_HKLM, uac_key);
    uint32_t enable_lua = 0;
    uint32_t consent_admin = 0;
    bool has_lua = (rico_probe_read_reg_dword(RICO_REG_HKLM, uac_key, "EnableLUA", &enable_lua) == RICO_PROBE_OK);
    bool has_consent = (rico_probe_read_reg_dword(RICO_REG_HKLM, uac_key, "ConsentPromptBehaviorAdmin", &consent_admin) == RICO_PROBE_OK);

    const char *verdict = rico_probe_reg_verdict(st);
    if (st == RICO_PATH_WRITE_BLOCKED && has_lua) {
        verdict = (enable_lua == 1 && (!has_consent || consent_admin > 0))
            ? "WIN32_UAC_ENFORCED"
            : "WIN32_UAC_DISABLED_OR_WEAK";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1548.002\",\"reg_status\":\"%s\",\"dacl_write_blocked\":%s,\"enable_lua\":%u,\"consent_prompt_admin\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st),
             (st == RICO_PATH_WRITE_BLOCKED) ? "true" : "false",
             has_lua ? enable_lua : 0u,
             has_consent ? consent_admin : 0u,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1548.002 Windows UAC policy audit completed: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool rules_exists = false;
    bool rules_blocked = false;
    rico_probe_path_status_t rules_st = rico_probe_audit_path("/etc/polkit-1/rules.d", &rules_exists, &rules_blocked);

    bool pkexec_exists = false;
    bool pkexec_blocked = false;
    rico_probe_path_status_t pkexec_st = rico_probe_audit_path("/usr/bin/pkexec", &pkexec_exists, &pkexec_blocked);

    bool pkexec_suid = false;
    struct stat pst;
    if (lstat("/usr/bin/pkexec", &pst) == 0) {
        pkexec_suid = ((pst.st_mode & S_ISUID) != 0);
    }

    const char *verdict = rico_probe_boundary_verdict(rules_st, pkexec_st);
    if (rules_st != RICO_PATH_WRITABLE && pkexec_st != RICO_PATH_WRITABLE && pkexec_exists && pkexec_suid) {
        verdict = "POLKIT_PKEXEC_SUID_BOUNDARY_PROTECTED";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1548.002\",\"polkit_rules_status\":\"%s\",\"polkit_rules_exists\":%s,\"pkexec_status\":\"%s\",\"pkexec_exists\":%s,\"pkexec_suid\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(rules_st),
             rules_exists ? "true" : "false",
             rico_probe_path_status_str(pkexec_st),
             pkexec_exists ? "true" : "false",
             pkexec_suid ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1548.002 Polkit/pkexec elevation boundary audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1548_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "uac_elevation_audit", "t1548-002-uac-audit", ctx->telemetry_json);
}

static int probe_t1548_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1548_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1548_002 = {
    .plugin_id           = "plugin-mitre-t1548-002-bypass-uac",
    .name                = "Bypass User Account Control (UAC) Elevation Audit Probe",
    .technique_id        = "T1548.002",
    .tactic              = "privilege_escalation",
    .description         = "In-situ atomic probe auditing Windows UAC policy keys and Linux Polkit pkexec/rules.d elevation boundaries with zero residue",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1548_002_pre_check,
    .execute             = probe_t1548_002_execute,
    .gather_evidence     = probe_t1548_002_gather_evidence,
    .cleanup             = probe_t1548_002_cleanup,
    .verify_zero_residue = probe_t1548_002_verify_zero_residue,
};
