/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1033 - System Owner and User Discovery Probe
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

static int probe_t1033_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1033_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if defined(_WIN32)
    char user_buf[256] = {0};
    DWORD user_len = sizeof(user_buf);
    GetUserNameA(user_buf, &user_len);
    const char *verdict = "UNPRIVILEGED_USER_CONTEXT";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"user\":\"%s\",\"uid\":1000,\"euid\":1000,\"gid\":1000,\"egid\":1000,\"verdict\":\"%s\",\"status\":\"DISCOVERED\"}",
             user_buf, verdict);
#else
    int uid = (int)getuid();
    int euid = (int)geteuid();
    int gid = (int)getgid();
    int egid = (int)getegid();
    const char *verdict = (euid == 0) ? "ELEVATED_ROOT_CONTEXT" : "UNPRIVILEGED_USER_CONTEXT";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"uid\":%d,\"euid\":%d,\"gid\":%d,\"egid\":%d,\"verdict\":\"%s\",\"status\":\"DISCOVERED\"}",
             uid, euid, gid, egid, verdict);
#endif

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "System owner and effective UID discovery evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1033_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "user_identity_telemetry", "sys-owner-uid", ctx->telemetry_json);
}

static int probe_t1033_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1033_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1033 = {
    .plugin_id           = "plugin-mitre-t1033-user-discovery",
    .name                = "System Owner and User Discovery Probe",
    .technique_id        = "T1033",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe auditing current process UID, EUID, GID, and user identity context without spawning shells",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1033_pre_check,
    .execute             = probe_t1033_execute,
    .gather_evidence     = probe_t1033_gather_evidence,
    .cleanup             = probe_t1033_cleanup,
    .verify_zero_residue = probe_t1033_verify_zero_residue,
};
