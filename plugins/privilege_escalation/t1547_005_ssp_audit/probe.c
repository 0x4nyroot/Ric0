/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1547.005 - Security Support Provider (SSP) DLL and PAM Module Audit Probe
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

static int probe_t1547_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1547_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char sec_pkgs[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa", "Security Packages", sec_pkgs, sizeof(sec_pkgs));
    char safe_pkgs[256] = {0};
    rico_probe_sanitize_json_ascii(sec_pkgs, safe_pkgs, sizeof(safe_pkgs));
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa\\OSConfig");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1547.005\","
             "\"security_packages\":\"%s\",\"osconfig_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_pkgs, rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1547.005 Windows LSA Security Packages audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/lib/x86_64-linux-gnu/security", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/lib/security", &p2_exists, &p2_blocked);

    int sec_mods_1 = 0, sec_writable_1 = 0, sec_mods_2 = 0, sec_writable_2 = 0;
    char first_w[128] = {0};
    (void)rico_probe_scan_dir_directive("/lib/x86_64-linux-gnu/security", NULL, &sec_mods_1, &sec_writable_1, NULL, first_w, sizeof(first_w));
    (void)rico_probe_scan_dir_directive("/usr/lib/security", NULL, &sec_mods_2, &sec_writable_2, NULL,
                                        first_w[0] ? NULL : first_w, first_w[0] ? 0 : sizeof(first_w));

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || sec_writable_1 > 0 || sec_writable_2 > 0)
        ? "PAM_SECURITY_MODULE_WRITABLE"
        : "SSP_PAM_MODULE_BOUNDARIES_HARDENED";

    char safe_w[128] = {0};
    rico_probe_sanitize_json_ascii(first_w, safe_w, sizeof(safe_w));
    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1547.005\",\"sec_modules_lib64\":%d,\"sec_writable_lib64\":%d,"
             "\"sec_modules_usrlib\":%d,\"sec_writable_usrlib\":%d,\"first_writable\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             sec_mods_1, sec_writable_1, sec_mods_2, sec_writable_2, safe_w,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1547.005 PAM/SSP module audit (scanned=%d, writable=%d): %s",
             sec_mods_1 + sec_mods_2, sec_writable_1 + sec_writable_2, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1547_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ssp_module_audit", "t1547-005-ssp-audit", ctx->telemetry_json);
}

static int probe_t1547_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1547_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1547_005 = {
    .plugin_id           = "plugin-mitre-t1547-005-ssp-audit",
    .name                = "Security Support Provider (SSP) DLL and PAM Module Audit Probe",
    .technique_id        = "T1547.005",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing LSA Security Packages and Linux PAM security module directory permissions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1547_005_pre_check,
    .execute             = probe_t1547_005_execute,
    .gather_evidence     = probe_t1547_005_gather_evidence,
    .cleanup             = probe_t1547_005_cleanup,
    .verify_zero_residue = probe_t1547_005_verify_zero_residue,
};
