/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1546.010 - AppCert DLLs Session Manager Audit Probe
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

static int probe_t1546_010_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_010_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t safe_dll = 0;
    (void)rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager", "SafeDllSearchMode", &safe_dll);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1546.010\","
             "\"safe_dll_search_mode\":%u,\"appcert_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)safe_dll, rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1546.010 Windows AppCertDlls audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/security/limits.conf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/pam.d", &p2_exists, &p2_blocked);

    bool preload_exists = false, preload_blocked = true;
    (void)rico_probe_audit_path("/etc/ld.so.preload", &preload_exists, &preload_blocked);

    int pam_files = 0, pam_writable = 0;
    bool pam_exec_found = false;
    (void)rico_probe_scan_dir_directive("/etc/pam.d", "pam_exec", &pam_files, &pam_writable, &pam_exec_found, NULL, 0);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || (preload_exists && !preload_blocked) || pam_writable > 0)
        ? "PRELOAD_OR_PAM_HOOK_WRITABLE"
        : (pam_exec_found ? "PAM_EXEC_HOOK_CONFIGURED_READ_ONLY" : "APPCERT_EQUIVALENT_BOUNDARIES_HARDENED");

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1546.010\",\"ld_so_preload_exists\":%s,\"ld_so_preload_write_blocked\":%s,"
             "\"pam_files\":%d,\"pam_writable\":%d,\"pam_exec_present\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             preload_exists ? "true" : "false", preload_blocked ? "true" : "false",
             pam_files, pam_writable, pam_exec_found ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1546.010 AppCert/preload/PAM hook audit (pam_files=%d, writable=%d): %s",
             pam_files, pam_writable, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1546_010_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appcert_dll_audit", "t1546-010-appcert-audit", ctx->telemetry_json);
}

static int probe_t1546_010_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1546_010_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1546_010 = {
    .plugin_id           = "plugin-mitre-t1546-010-appcert-dlls",
    .name                = "AppCert DLLs Session Manager Audit Probe",
    .technique_id        = "T1546.010",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing Session Manager AppCertDlls DACLs and PAM security limits write protection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1546_010_pre_check,
    .execute             = probe_t1546_010_execute,
    .gather_evidence     = probe_t1546_010_gather_evidence,
    .cleanup             = probe_t1546_010_cleanup,
    .verify_zero_residue = probe_t1546_010_verify_zero_residue,
};
