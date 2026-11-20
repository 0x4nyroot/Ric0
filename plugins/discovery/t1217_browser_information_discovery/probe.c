/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1217 - Browser Information Profile and History Audit Probe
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

static int probe_t1217_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1217_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(RICO_REG_HKLM, "Software\\Policies\\Google\\Chrome");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1217\","
             "\"chrome_policy_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1217 Windows Chrome policy registry audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/chromium/policies/managed", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/opt/chrome/policies/managed", &p2_exists, &p2_blocked);

    int chromium_pol = 0, chromium_writable = 0, chrome_pol = 0, chrome_writable = 0;
    (void)rico_probe_scan_dir_directive("/etc/chromium/policies/managed", NULL, &chromium_pol, &chromium_writable, NULL, NULL, 0);
    (void)rico_probe_scan_dir_directive("/etc/opt/chrome/policies/managed", NULL, &chrome_pol, &chrome_writable, NULL, NULL, 0);

    bool user_profile_present = false;
    const char *home = getenv("HOME");
    if (home && home[0] == '/') {
        char prof[512];
        if (snprintf(prof, sizeof(prof), "%s/.mozilla/firefox", home) < (int)sizeof(prof) && access(prof, R_OK) == 0) {
            user_profile_present = true;
        }
        if (snprintf(prof, sizeof(prof), "%s/.config/google-chrome", home) < (int)sizeof(prof) && access(prof, R_OK) == 0) {
            user_profile_present = true;
        }
    }

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || chromium_writable > 0 || chrome_writable > 0)
        ? "BROWSER_POLICY_DIR_WRITABLE"
        : (user_profile_present ? "USER_BROWSER_PROFILE_READABLE" : "BROWSER_POLICY_BOUNDARIES_HARDENED");

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1217\",\"chromium_policy_files\":%d,\"chromium_writable\":%d,"
             "\"chrome_policy_files\":%d,\"chrome_writable\":%d,\"user_profile_readable\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             chromium_pol, chromium_writable, chrome_pol, chrome_writable,
             user_profile_present ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1217 browser policy/profile audit (policies=%d, user_profile=%s): %s",
             chromium_pol + chrome_pol, user_profile_present ? "yes" : "no", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1217_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "browser_info_discovery", "t1217-browser-audit", ctx->telemetry_json);
}

static int probe_t1217_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1217_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1217 = {
    .plugin_id           = "plugin-mitre-t1217-browser-info",
    .name                = "Browser Information Profile and History Audit Probe",
    .technique_id        = "T1217",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe auditing system browser policy configurations and profile database access controls",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1217_pre_check,
    .execute             = probe_t1217_execute,
    .gather_evidence     = probe_t1217_gather_evidence,
    .cleanup             = probe_t1217_cleanup,
    .verify_zero_residue = probe_t1217_verify_zero_residue,
};
