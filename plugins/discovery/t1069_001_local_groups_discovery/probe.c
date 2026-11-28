/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1069.001 - Local Permission Groups Discovery Probe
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

static int probe_t1069_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1069_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
struct stat st_grp;
    bool group_safe = false;
    if (stat("/etc/group", &st_grp) == 0) {
        group_safe = ((st_grp.st_mode & S_IWOTH) == 0);
    }
    bool gshadow_blocked = (access("/etc/gshadow", R_OK) != 0);
    const char *verdict = (group_safe && gshadow_blocked) ? "GROUP_DATABASE_HARDENED" : "GSHADOW_OR_GROUP_EXPOSED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"group_non_world_writable\":%s,\"gshadow_unprivileged_read_blocked\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             group_safe ? "true" : "false", gshadow_blocked ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Local permission groups posture evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1069_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "local_groups_telemetry", "etc-group-audit", ctx->telemetry_json);
}

static int probe_t1069_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1069_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1069_001 = {
    .plugin_id           = "plugin-mitre-t1069-001-local-groups",
    .name                = "Local Permission Groups Discovery Probe",
    .technique_id        = "T1069.001",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe auditing /etc/group and /etc/gshadow access restrictions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1069_001_pre_check,
    .execute             = probe_t1069_001_execute,
    .gather_evidence     = probe_t1069_001_gather_evidence,
    .cleanup             = probe_t1069_001_cleanup,
    .verify_zero_residue = probe_t1069_001_verify_zero_residue,
};
