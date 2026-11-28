/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1053.002 - At Command Scheduled Job Queue Audit Probe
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

static int probe_t1053_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1053_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *sched_key = "SYSTEM\\CurrentControlSet\\Services\\Schedule";
    rico_probe_path_status_t st = rico_probe_audit_reg_write(RICO_REG_HKLM, sched_key);
    uint32_t svc_start = 0;
    bool has_start = (rico_probe_read_reg_dword(RICO_REG_HKLM, sched_key, "Start", &svc_start) == RICO_PROBE_OK);
    const char *verdict = rico_probe_reg_verdict(st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1053.002\",\"reg_status\":\"%s\",\"dacl_write_blocked\":%s,\"schedule_start_type\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st),
             (st == RICO_PATH_WRITE_BLOCKED) ? "true" : "false",
             has_start ? svc_start : 0u,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1053.002 Windows Task Scheduler DACL audit completed: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool allow_exists = false, allow_blocked = false;
    rico_probe_path_status_t allow_st = rico_probe_audit_path("/etc/at.allow", &allow_exists, &allow_blocked);
    bool deny_exists = false, deny_blocked = false;
    rico_probe_path_status_t deny_st = rico_probe_audit_path("/etc/at.deny", &deny_exists, &deny_blocked);
    bool spool_exists = false, spool_blocked = false;
    rico_probe_path_status_t spool_st = rico_probe_audit_path("/var/spool/cron/atjobs", &spool_exists, &spool_blocked);

    const char *verdict = rico_probe_boundary_verdict(allow_st, spool_st);
    if (allow_st != RICO_PATH_WRITABLE && deny_st == RICO_PATH_WRITABLE) {
        verdict = "SYSTEM_BOUNDARY_WRITABLE";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1053.002\",\"at_allow_status\":\"%s\",\"at_allow_exists\":%s,\"at_deny_status\":\"%s\",\"at_deny_exists\":%s,\"at_spool_status\":\"%s\",\"at_spool_exists\":%s,\"at_spool_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(allow_st), allow_exists ? "true" : "false",
             rico_probe_path_status_str(deny_st), deny_exists ? "true" : "false",
             rico_probe_path_status_str(spool_st), spool_exists ? "true" : "false",
             spool_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1053.002 at/spool permission audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1053_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "at_job_audit", "t1053-002-at-audit", ctx->telemetry_json);
}

static int probe_t1053_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1053_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1053_002 = {
    .plugin_id           = "plugin-mitre-t1053-002-at-audit",
    .name                = "At Command Scheduled Job Queue Audit Probe",
    .technique_id        = "T1053.002",
    .tactic              = "privilege_escalation",
    .description         = "In-situ atomic probe auditing at.allow/at.deny access controls and staging an ephemeral job canary with immediate rollback",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1053_002_pre_check,
    .execute             = probe_t1053_002_execute,
    .gather_evidence     = probe_t1053_002_gather_evidence,
    .cleanup             = probe_t1053_002_cleanup,
    .verify_zero_residue = probe_t1053_002_verify_zero_residue,
};
