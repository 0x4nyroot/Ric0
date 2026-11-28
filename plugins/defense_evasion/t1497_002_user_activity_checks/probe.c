/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1497.002 - Sandbox Evasion User Activity and PTY Audit Probe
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

static int probe_t1497_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1497_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1497.002", RICO_REG_HKCU, "Control Panel\\Mouse",
        "/var/run/utmp", "/proc/loadavg");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/run/utmp", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/loadavg", &p2_exists, &p2_blocked);

    bool dev_pts_present = (access("/dev/pts", F_OK) == 0);
    bool loadavg_readable = false;
    double load_1m = -1.0;

    char load_buf[128];
    size_t load_len = 0;
    if (rico_probe_read_text_bounded("/proc/loadavg", load_buf, sizeof(load_buf), &load_len) == 0 && load_len > 0) {
        char *endptr = NULL;
        double parsed = strtod(load_buf, &endptr);
        if (endptr != load_buf) {
            load_1m = parsed;
            loadavg_readable = true;
        }
    }
    rico_probe_secure_zero(load_buf, sizeof(load_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1497.002\",\"utmp_status\":\"%s\",\"loadavg_status\":\"%s\","
             "\"loadavg_readable\":%s,\"load_1m\":%.2f,\"dev_pts_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             loadavg_readable ? "true" : "false", load_1m,
             dev_pts_present ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1497.002 user activity/PTY posture audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1497_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "sandbox_user_activity_audit", "t1497-002-activity-audit", ctx->telemetry_json);
}

static int probe_t1497_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1497_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1497_002 = {
    .plugin_id           = "plugin-mitre-t1497-002-user-activity",
    .name                = "Sandbox Evasion User Activity and PTY Audit Probe",
    .technique_id        = "T1497.002",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe inspecting /var/run/utmp, /dev/pts, and /proc/loadavg user activity telemetry",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1497_002_pre_check,
    .execute             = probe_t1497_002_execute,
    .gather_evidence     = probe_t1497_002_gather_evidence,
    .cleanup             = probe_t1497_002_cleanup,
    .verify_zero_residue = probe_t1497_002_verify_zero_residue,
};
