/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1499.001 - OS Exhaustion Flood SYN Cookies and PID Max Guardrail Probe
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

static int probe_t1499_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1499_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1499.001", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
        "/proc/sys/net/ipv4/tcp_syncookies", "/proc/sys/kernel/pid_max");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/net/ipv4/tcp_syncookies", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/kernel/pid_max", &p2_exists, &p2_blocked);

    int syncookies = 0;
    int pid_max = 0;
    char s_buf[32];
    size_t s_len = 0;
    if (rico_probe_read_text_bounded("/proc/sys/net/ipv4/tcp_syncookies", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        syncookies = atoi(s_buf);
    }
    if (rico_probe_read_text_bounded("/proc/sys/kernel/pid_max", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        pid_max = atoi(s_buf);
    }
    rico_probe_secure_zero(s_buf, sizeof(s_buf));

    const char *verdict = (syncookies >= 1) ? "SYNCOOKIES_OS_FLOOD_GUARD_ACTIVE" : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1499.001\",\"tcp_syncookies\":%d,\"kernel_pid_max\":%d,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             syncookies, pid_max,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1499.001 OS exhaustion flood syncookies/pid_max audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1499_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "os_exhaustion_flood_guardrail", "t1499-001-os-exhaustion", ctx->telemetry_json);
}

static int probe_t1499_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1499_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1499_001 = {
    .plugin_id           = "plugin-mitre-t1499-001-os-exhaustion-guard",
    .name                = "OS Exhaustion Flood SYN Cookies and PID Max Guardrail Probe",
    .technique_id        = "T1499.001",
    .tactic              = "impact",
    .description         = "In-memory atomic probe auditing Linux net.ipv4.tcp_syncookies and kernel.pid_max OS exhaustion flood guardrails",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1499_001_pre_check,
    .execute             = probe_t1499_001_execute,
    .gather_evidence     = probe_t1499_001_gather_evidence,
    .cleanup             = probe_t1499_001_cleanup,
    .verify_zero_residue = probe_t1499_001_verify_zero_residue,
};
