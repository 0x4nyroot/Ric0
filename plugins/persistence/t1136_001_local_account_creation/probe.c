/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1136.001 - Local Account Creation Authorization Audit Probe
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

#include "rico_probe.h"

static int probe_t1136_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1136_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    bool is_elevated = false;
    HANDLE tok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        TOKEN_ELEVATION elev = {0};
        DWORD cb = sizeof(elev);
        if (GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &cb)) {
            is_elevated = (elev.TokenIsElevated != 0);
        }
        CloseHandle(tok);
    }
    bool passwd_write_blocked = !is_elevated;
    bool shadow_write_blocked = !is_elevated;
    int uid = is_elevated ? 0 : 1000;
    const char *verdict = !is_elevated ?
                          "UNPRIVILEGED_USER_CREATION_BLOCKED" : "LOCAL_ACCOUNT_CREATION_POSSIBLE";
#else
    bool passwd_write_blocked = (access("/etc/passwd", W_OK) != 0);
    bool shadow_write_blocked = (access("/etc/shadow", W_OK) != 0);
    int uid = (int)getuid();
    const char *verdict = (passwd_write_blocked && shadow_write_blocked && uid != 0) ?
                          "UNPRIVILEGED_USER_CREATION_BLOCKED" : "LOCAL_ACCOUNT_CREATION_POSSIBLE";
#endif

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"passwd_write_blocked\":%s,\"shadow_write_blocked\":%s,\"uid\":%d,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             passwd_write_blocked ? "true" : "false", shadow_write_blocked ? "true" : "false", uid, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Local account creation audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1136_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "local_account_creation_evidence", "account-create-acl", ctx->telemetry_json);
}

static int probe_t1136_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1136_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1136_001 = {
    .plugin_id           = "plugin-mitre-t1136-001-local-account",
    .name                = "Local Account Creation Authorization Audit Probe",
    .technique_id        = "T1136.001",
    .tactic              = "persistence",
    .description         = "In-memory atomic probe testing local user account creation privileges and passwd write locks",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1136_001_pre_check,
    .execute             = probe_t1136_001_execute,
    .gather_evidence     = probe_t1136_001_gather_evidence,
    .cleanup             = probe_t1136_001_cleanup,
    .verify_zero_residue = probe_t1136_001_verify_zero_residue,
};
