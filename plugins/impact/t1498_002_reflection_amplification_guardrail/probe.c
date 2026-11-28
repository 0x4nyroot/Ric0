/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1498.002 - Reflection Amplification rp_filter and Broadcast ICMP Probe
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

static int probe_t1498_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1498_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1498.002", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\NtpServer",
        "/proc/sys/net/ipv4/conf/all/rp_filter", "/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/net/ipv4/conf/all/rp_filter", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", &p2_exists, &p2_blocked);

    int rp_filter = 0;
    int ignore_bcast = 0;
    char s_buf[32];
    size_t s_len = 0;
    if (rico_probe_read_text_bounded("/proc/sys/net/ipv4/conf/all/rp_filter", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        rp_filter = atoi(s_buf);
    }
    if (rico_probe_read_text_bounded("/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        ignore_bcast = atoi(s_buf);
    }
    rico_probe_secure_zero(s_buf, sizeof(s_buf));

    const char *verdict = (rp_filter >= 1 && ignore_bcast == 1)
        ? "BCP38_AND_SMURF_GUARD_ACTIVE"
        : rico_probe_boundary_verdict(st1, st2);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1498.002\",\"rp_filter\":%d,\"icmp_echo_ignore_broadcasts\":%d,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rp_filter, ignore_bcast,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1498.002 Reflection amplification rp_filter/broadcast audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1498_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "reflection_amplification_guardrail", "t1498-002-reflection-flood", ctx->telemetry_json);
}

static int probe_t1498_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1498_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1498_002 = {
    .plugin_id           = "plugin-mitre-t1498-002-reflection-flood",
    .name                = "Reflection Amplification rp_filter and Broadcast ICMP Probe",
    .technique_id        = "T1498.002",
    .tactic              = "impact",
    .description         = "In-memory atomic probe auditing Linux rp_filter (BCP38 source validation) and icmp_echo_ignore_broadcasts anti-amplification guardrails",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1498_002_pre_check,
    .execute             = probe_t1498_002_execute,
    .gather_evidence     = probe_t1498_002_gather_evidence,
    .cleanup             = probe_t1498_002_cleanup,
    .verify_zero_residue = probe_t1498_002_verify_zero_residue,
};
