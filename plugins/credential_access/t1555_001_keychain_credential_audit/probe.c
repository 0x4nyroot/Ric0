/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1555.001 - Credentials from Password Stores: Keychain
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

#if !defined(_WIN32)
#include <unistd.h>
#endif

#include "rico_probe.h"

static int probe_t1555_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1555_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(__APPLE__)
    bool sys_kc_ex = false, sys_kc_blk = true;
    rico_probe_path_status_t st_sys = rico_probe_audit_path(
        "/Library/Keychains/System.keychain", &sys_kc_ex, &sys_kc_blk);
    bool sys_kc_readable = (access("/Library/Keychains/System.keychain", R_OK) == 0);

    bool sys_key_ex = false, sys_key_blk = true;
    rico_probe_path_status_t st_skey = rico_probe_audit_path(
        "/var/db/SystemKey", &sys_key_ex, &sys_key_blk);
    bool sys_key_readable = (access("/var/db/SystemKey", R_OK) == 0);

    const char *home = getenv("HOME");
    bool login_kc_exists = false, login_kc_readable = false;
    if (home && home[0]) {
        char login_kc[512];
        snprintf(login_kc, sizeof(login_kc), "%.460s/Library/Keychains/login.keychain-db", home);
        bool l_blk = true;
        (void)rico_probe_audit_path(login_kc, &login_kc_exists, &l_blk);
        login_kc_readable = (access(login_kc, R_OK) == 0);
    }

    char sec_bin[256] = {0};
    const char *sec_cands[] = { "/usr/bin/security" };
    bool security_cli_present = (rico_probe_check_bin_in_path(sec_cands, 1, sec_bin, sizeof(sec_bin)) == 0);

    const char *verdict;
    if ((sys_key_ex && sys_key_readable && geteuid() != 0) || !sys_kc_blk || !sys_key_blk) {
        verdict = "MACOS_SYSTEMKEY_OR_KEYCHAIN_EXPOSED";
    } else if (login_kc_readable) {
        verdict = "USER_LOGIN_KEYCHAIN_PRESENT_SYSTEMKEY_LOCKED";
    } else {
        verdict = "MACOS_KEYCHAIN_BOUNDARIES_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"macos\",\"technique_id\":\"T1555.001\","
             "\"system_keychain_status\":\"%s\",\"system_keychain_readable\":%s,"
             "\"systemkey_status\":\"%s\",\"systemkey_readable\":%s,"
             "\"login_keychain_exists\":%s,\"login_keychain_readable\":%s,"
             "\"security_cli_present\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st_sys), sys_kc_readable ? "true" : "false",
             rico_probe_path_status_str(st_skey), sys_key_readable ? "true" : "false",
             login_kc_exists ? "true" : "false", login_kc_readable ? "true" : "false",
             security_cli_present ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1555.001 macOS Keychain audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1555.001 macOS Keychain audit requires a macOS host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1555_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "keychain_credential_audit", "t1555-001-keychain", ctx->telemetry_json);
}

static int probe_t1555_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1555_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1555_001 = {
    .plugin_id           = "plugin-mitre-t1555-001-keychain-audit",
    .name                = "Credentials from Password Stores: Keychain",
    .technique_id        = "T1555.001",
    .tactic              = "credential_access",
    .description         = "macOS-only atomic probe auditing /Library/Keychains/System.keychain, /var/db/SystemKey, and user login.keychain-db ACL boundaries",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1555_001_pre_check,
    .execute             = probe_t1555_001_execute,
    .gather_evidence     = probe_t1555_001_gather_evidence,
    .cleanup             = probe_t1555_001_cleanup,
    .verify_zero_residue = probe_t1555_001_verify_zero_residue,
};
