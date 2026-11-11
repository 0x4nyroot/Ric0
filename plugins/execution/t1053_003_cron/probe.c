/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1053.003 - Cron Job Directory and Crontab Write Permission Audit Probe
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

static int probe_t1053_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1053_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
bool crontab_write_blocked = (access("/etc/crontab", W_OK) != 0);
    bool crond_write_blocked = (access("/etc/cron.d", W_OK) != 0);
    const char *verdict = (crontab_write_blocked && crond_write_blocked) ? "CRON_DIRECTORIES_HARDENED" : "CRON_WRITABLE_ESCALATION_RISK";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"crontab_write_blocked\":%s,\"cron_d_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             crontab_write_blocked ? "true" : "false", crond_write_blocked ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Cron job directory permission posture evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1053_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "cron_permission_audit", "etc-cron-acl", ctx->telemetry_json);
}

static int probe_t1053_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1053_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1053_003 = {
    .plugin_id           = "plugin-mitre-t1053-003-cron-audit",
    .name                = "Cron Job Directory and Crontab Write Permission Audit Probe",
    .technique_id        = "T1053.003",
    .tactic              = "execution",
    .description         = "In-memory atomic probe auditing /etc/crontab and /etc/cron.d against unauthorized write access",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1053_003_pre_check,
    .execute             = probe_t1053_003_execute,
    .gather_evidence     = probe_t1053_003_gather_evidence,
    .cleanup             = probe_t1053_003_cleanup,
    .verify_zero_residue = probe_t1053_003_verify_zero_residue,
};
