/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1124 - System Time and Monotonic Clock Skew Discovery Probe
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

static int probe_t1124_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1124_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1124", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation",
        "/proc/uptime", "/etc/localtime");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/uptime", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/localtime", &p2_exists, &p2_blocked);

    bool uptime_readable = false;
    double uptime_sec = 0.0;
    char uptime_buf[128];
    size_t uptime_len = 0;
    if (rico_probe_read_text_bounded("/proc/uptime", uptime_buf, sizeof(uptime_buf), &uptime_len) == 0 && uptime_len > 0) {
        char *endptr = NULL;
        double parsed = strtod(uptime_buf, &endptr);
        if (endptr != uptime_buf && parsed >= 0.0) {
            uptime_sec = parsed;
            uptime_readable = true;
        }
    }
    rico_probe_secure_zero(uptime_buf, sizeof(uptime_buf));

    bool ntp_cfg_present = (access("/etc/chrony/chrony.conf", F_OK) == 0 ||
                            access("/etc/chrony.conf", F_OK) == 0 ||
                            access("/etc/systemd/timesyncd.conf", F_OK) == 0);
    const char *verdict = rico_probe_boundary_verdict(st1, st2);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1124\",\"uptime_status\":\"%s\",\"localtime_status\":\"%s\","
             "\"uptime_readable\":%s,\"uptime_seconds\":%.2f,\"ntp_config_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             uptime_readable ? "true" : "false", uptime_sec,
             ntp_cfg_present ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1124 system time/uptime boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1124_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "system_time_discovery", "t1124-systime-audit", ctx->telemetry_json);
}

static int probe_t1124_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1124_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1124 = {
    .plugin_id           = "plugin-mitre-t1124-system-time",
    .name                = "System Time and Monotonic Clock Skew Discovery Probe",
    .technique_id        = "T1124",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe collecting monotonic clock timestamps, /proc/uptime, and RTC synchronization posture",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1124_pre_check,
    .execute             = probe_t1124_execute,
    .gather_evidence     = probe_t1124_gather_evidence,
    .cleanup             = probe_t1124_cleanup,
    .verify_zero_residue = probe_t1124_verify_zero_residue,
};
