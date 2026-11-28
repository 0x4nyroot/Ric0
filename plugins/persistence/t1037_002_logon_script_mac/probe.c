/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1037.002 - Boot or Logon Initialization Scripts: Logon Script Mac Probe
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

static int probe_t1037_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1037_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(__APPLE__)
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/Library/Preferences/com.apple.loginwindow.plist", &p1_exists, &p1_blocked);

    const char *home = getenv("HOME");
    char user_plist[512] = "/var/root/Library/Preferences/com.apple.loginwindow.plist";
    if (home && home[0] != '\0') {
        snprintf(user_plist, sizeof(user_plist), "%s/Library/Preferences/com.apple.loginwindow.plist", home);
    }
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path(user_plist, &p2_exists, &p2_blocked);

    static const char *const k_hooks[] = {"LoginHook", "LogoutHook"};
    bool global_hook = false, user_hook = false;
    char matched[64] = {0};
    size_t b1 = 0, b2 = 0;
    (void)rico_probe_scan_file_tokens("/Library/Preferences/com.apple.loginwindow.plist", k_hooks, 2, &global_hook, &b1, matched, sizeof(matched));
    (void)rico_probe_scan_file_tokens(user_plist, k_hooks, 2, &user_hook, &b2,
                                      matched[0] ? NULL : matched, matched[0] ? 0 : sizeof(matched));

    const char *verdict = (global_hook || user_hook)
        ? "MACOS_LOGINWINDOW_HOOK_PRESENT"
        : (((p1_exists && !p1_blocked)) ? "GLOBAL_LOGINWINDOW_PLIST_WRITABLE" : "MACOS_LOGIN_HOOK_HARDENED");

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"macos\",\"technique_id\":\"T1037.002\","
             "\"global_hook_detected\":%s,\"user_hook_detected\":%s,\"matched_key\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             global_hook ? "true" : "false", user_hook ? "true" : "false", matched,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1037.002 macOS LoginHook audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1037.002 macOS loginwindow LoginHook probe requires a macOS host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1037_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "logon_script_mac_audit", "t1037-002-logon-script-mac", ctx->telemetry_json);
}

static int probe_t1037_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1037_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1037_002 = {
    .plugin_id           = "plugin-mitre-t1037-002-logon-script-mac",
    .name                = "Boot or Logon Initialization Scripts: Logon Script Mac Probe",
    .technique_id        = "T1037.002",
    .tactic              = "persistence",
    .description         = "macOS-only atomic probe auditing com.apple.loginwindow.plist write permissions and LoginHook/LogoutHook persistence entries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1037_002_pre_check,
    .execute             = probe_t1037_002_execute,
    .gather_evidence     = probe_t1037_002_gather_evidence,
    .cleanup             = probe_t1037_002_cleanup,
    .verify_zero_residue = probe_t1037_002_verify_zero_residue,
};
