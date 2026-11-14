/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1029 - Scheduled Transfer Anacron and Timer Window Boundary Probe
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

static int probe_t1029_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1029_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1029", RICO_REG_HKLM,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree",
        "/etc/anacrontab", "/etc/cron.daily");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/anacrontab", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/cron.daily", &p2_exists, &p2_blocked);

    bool start_hours_range_set = false;
    char ana_buf[4096];
    size_t ana_len = 0;
    if (rico_probe_read_text_bounded("/etc/anacrontab", ana_buf, sizeof(ana_buf), &ana_len) == 0 && ana_len > 0) {
        if (strstr(ana_buf, "START_HOURS_RANGE") != NULL) start_hours_range_set = true;
    }
    rico_probe_secure_zero(ana_buf, sizeof(ana_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1029\",\"anacrontab_status\":\"%s\",\"cron_daily_status\":\"%s\","
             "\"start_hours_range_configured\":%s,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             start_hours_range_set ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1029 Scheduled transfer time window boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1029_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "scheduled_transfer_window_audit", "t1029-scheduled-transfer", ctx->telemetry_json);
}

static int probe_t1029_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1029_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1029 = {
    .plugin_id           = "plugin-mitre-t1029-scheduled-transfer",
    .name                = "Scheduled Transfer Anacron and Timer Window Boundary Probe",
    .technique_id        = "T1029",
    .tactic              = "exfiltration",
    .description         = "In-memory atomic probe auditing /etc/anacrontab START_HOURS_RANGE, /etc/cron.daily DAC protections, and Windows TaskCache boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1029_pre_check,
    .execute             = probe_t1029_execute,
    .gather_evidence     = probe_t1029_gather_evidence,
    .cleanup             = probe_t1029_cleanup,
    .verify_zero_residue = probe_t1029_verify_zero_residue,
};
