/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1555.002 - Credentials from Password Stores: Securityd Memory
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

static int probe_t1555_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1555_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(__APPLE__)
    bool sd_ex = false, sd_blk = true;
    rico_probe_path_status_t st_sd = rico_probe_audit_path("/usr/libexec/securityd", &sd_ex, &sd_blk);

    bool auth_ex = false, auth_blk = true;
    rico_probe_path_status_t st_auth = rico_probe_audit_path("/var/db/auth.db", &auth_ex, &auth_blk);
    bool auth_rw = (access("/var/db/auth.db", W_OK) == 0);

    bool plist_ex = false, plist_blk = true;
    rico_probe_path_status_t st_plist = rico_probe_audit_path(
        "/System/Library/LaunchDaemons/com.apple.securityd.plist", &plist_ex, &plist_blk);

    const char *verdict;
    if ((sd_ex && !sd_blk) || (auth_ex && auth_rw && geteuid() != 0) || (plist_ex && !plist_blk)) {
        verdict = "SECURITYD_OR_AUTH_DB_WRITABLE";
    } else {
        verdict = "SECURITYD_SIP_AND_AUTH_DB_HARDENED";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"macos\",\"technique_id\":\"T1555.002\","
             "\"securityd_status\":\"%s\",\"auth_db_status\":\"%s\","
             "\"securityd_plist_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st_sd), rico_probe_path_status_str(st_auth),
             rico_probe_path_status_str(st_plist), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1555.002 macOS securityd protection audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1555.002 macOS Securityd Memory probe requires a macOS host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1555_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "securityd_memory_audit", "t1555-002-securityd-mem", ctx->telemetry_json);
}

static int probe_t1555_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1555_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1555_002 = {
    .plugin_id           = "plugin-mitre-t1555-002-securityd-memory",
    .name                = "Credentials from Password Stores: Securityd Memory",
    .technique_id        = "T1555.002",
    .tactic              = "credential_access",
    .description         = "macOS-only atomic probe auditing /usr/libexec/securityd, /var/db/auth.db, and System LaunchDaemon protections against unauthorized securityd tampering",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1555_002_pre_check,
    .execute             = probe_t1555_002_execute,
    .gather_evidence     = probe_t1555_002_gather_evidence,
    .cleanup             = probe_t1555_002_cleanup,
    .verify_zero_residue = probe_t1555_002_verify_zero_residue,
};
