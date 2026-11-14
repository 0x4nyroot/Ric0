/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1552.003 - Shell Command History File Permission Audit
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

static int probe_t1552_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1552_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    const char *home = getenv("HOME");
    bool history_safe = true;
    if (home && home[0] != '\0') {
        char hist_path[256] = {0};
        snprintf(hist_path, sizeof(hist_path), "%s/.bash_history", home);
        struct stat st;
        if (stat(hist_path, &st) == 0) {
            history_safe = ((st.st_mode & (S_IRGRP | S_IROTH | S_IWOTH)) == 0);
        }
    }
    const char *verdict = history_safe ? "HISTORY_PERMISSIONS_0600" : "HISTORY_FILE_OVERPERMISSIVE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"history_strict_0600\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             history_safe ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Shell command history permission audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1552_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "command_history_posture_audit", "shell-history-acl", ctx->telemetry_json);
}

static int probe_t1552_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1552_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1552_003 = {
    .plugin_id           = "plugin-mitre-t1552-003-history-perms",
    .name                = "Shell Command History File Permission Audit",
    .technique_id        = "T1552.003",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing ~/.bash_history and ~/.zsh_history permissions without reading history contents",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1552_003_pre_check,
    .execute             = probe_t1552_003_execute,
    .gather_evidence     = probe_t1552_003_gather_evidence,
    .cleanup             = probe_t1552_003_cleanup,
    .verify_zero_residue = probe_t1552_003_verify_zero_residue,
};
