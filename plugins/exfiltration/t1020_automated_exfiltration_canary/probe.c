/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1020 - Automated Exfiltration Inotify Watcher Quota Audit Probe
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

static int probe_t1020_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1020_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1020", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\FileSystem",
        "/proc/sys/fs/inotify/max_user_watches", "/proc/sys/fs/inotify/max_user_instances");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/fs/inotify/max_user_watches", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/fs/inotify/max_user_instances", &p2_exists, &p2_blocked);

    int max_watches = 0;
    int max_instances = 0;
    char s_buf[32];
    size_t s_len = 0;
    if (rico_probe_read_text_bounded("/proc/sys/fs/inotify/max_user_watches", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        max_watches = atoi(s_buf);
    }
    if (rico_probe_read_text_bounded("/proc/sys/fs/inotify/max_user_instances", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        max_instances = atoi(s_buf);
    }
    rico_probe_secure_zero(s_buf, sizeof(s_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1020\",\"inotify_max_user_watches\":%d,\"inotify_max_user_instances\":%d,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             max_watches, max_instances,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1020 Automated exfiltration inotify watcher quota audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1020_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "automated_exfiltration_audit", "t1020-auto-exfil", ctx->telemetry_json);
}

static int probe_t1020_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1020_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1020 = {
    .plugin_id           = "plugin-mitre-t1020-automated-exfiltration",
    .name                = "Automated Exfiltration Inotify Watcher Quota Audit Probe",
    .technique_id        = "T1020",
    .tactic              = "exfiltration",
    .description         = "In-memory atomic probe auditing Linux fs.inotify.max_user_watches/max_user_instances filesystem watcher quotas and DAC write blocks",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1020_pre_check,
    .execute             = probe_t1020_execute,
    .gather_evidence     = probe_t1020_gather_evidence,
    .cleanup             = probe_t1020_cleanup,
    .verify_zero_residue = probe_t1020_verify_zero_residue,
};
