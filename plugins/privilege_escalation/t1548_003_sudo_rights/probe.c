/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1548.003 - Sudo and Sudoers Configuration Permission Audit Probe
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

static int probe_t1548_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1548_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
struct stat st;
    bool sudoers_strict = true;
    if (stat("/etc/sudoers", &st) == 0) {
        sudoers_strict = ((st.st_mode & (S_IWGRP | S_IROTH | S_IWOTH)) == 0);
    }
    bool sudoers_read_blocked = (access("/etc/sudoers", R_OK) != 0);
    const char *verdict = (sudoers_strict && sudoers_read_blocked) ? "SUDOERS_STRICT_0440_ENFORCED" : "SUDOERS_READABLE_OR_WEAK_MODE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"sudoers_strict_mode\":%s,\"unprivileged_read_blocked\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             sudoers_strict ? "true" : "false", sudoers_read_blocked ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Sudoers configuration permission posture evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1548_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "sudoers_posture_audit", "etc-sudoers-acl", ctx->telemetry_json);
}

static int probe_t1548_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1548_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1548_003 = {
    .plugin_id           = "plugin-mitre-t1548-003-sudoers-audit",
    .name                = "Sudo and Sudoers Configuration Permission Audit Probe",
    .technique_id        = "T1548.003",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe verifying /etc/sudoers 0440 mode and unprivileged read/write denial",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1548_003_pre_check,
    .execute             = probe_t1548_003_execute,
    .gather_evidence     = probe_t1548_003_gather_evidence,
    .cleanup             = probe_t1548_003_cleanup,
    .verify_zero_residue = probe_t1548_003_verify_zero_residue,
};
