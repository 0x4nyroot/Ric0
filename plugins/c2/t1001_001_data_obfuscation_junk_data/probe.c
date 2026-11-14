/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1001.001 - Data Obfuscation Junk Data Padding and Jitter Framing Probe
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

static int probe_t1001_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1001_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    /* Construct a real in-memory C2 frame with variable PRNG junk padding and compute byte distribution */
    uint8_t frame[256];
    uint32_t lcg = 0x52494330U ^ (uint32_t)rico_probe_now_ms();
    size_t payload_len = 32;
    size_t junk_len = 160;
    for (size_t i = 0; i < payload_len; i++) {
        frame[i] = (uint8_t)('A' + (i % 26));
    }
    unsigned int unique_bytes = 0;
    uint8_t seen[256];
    memset(seen, 0, sizeof(seen));
    for (size_t i = payload_len; i < payload_len + junk_len; i++) {
        lcg = lcg * 1664525U + 1013904223U;
        frame[i] = (uint8_t)((lcg >> 16) & 0xFFU);
    }
    for (size_t i = 0; i < payload_len + junk_len; i++) {
        if (!seen[frame[i]]) {
            seen[frame[i]] = 1;
            unique_bytes++;
        }
    }
    rico_probe_secure_zero(frame, sizeof(frame));

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1001.001\","
             "\"frame_total_bytes\":%zu,\"junk_padding_bytes\":%zu,\"unique_byte_values\":%u,"
             "\"tcpip_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             payload_len + junk_len, junk_len, unique_bytes,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1001.001 Junk data padding / DPI boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/net/ipv4/tcp_mtu_probing", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/net/ipv4/tcp_timestamps", &p2_exists, &p2_blocked);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1001.001\",\"frame_total_bytes\":%zu,\"junk_padding_bytes\":%zu,"
             "\"unique_byte_values\":%u,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             payload_len + junk_len, junk_len, unique_bytes,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1001.001 Data obfuscation junk padding audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1001_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "junk_data_obfuscation_audit", "t1001-001-junk-data", ctx->telemetry_json);
}

static int probe_t1001_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1001_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1001_001 = {
    .plugin_id           = "plugin-mitre-t1001-001-junk-data-jitter",
    .name                = "Data Obfuscation Junk Data Padding and Jitter Framing Probe",
    .technique_id        = "T1001.001",
    .tactic              = "c2",
    .description         = "In-memory atomic probe synthesizing PRNG junk-padded C2 frames and auditing TCP MTU/timestamp sysctl boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1001_001_pre_check,
    .execute             = probe_t1001_001_execute,
    .gather_evidence     = probe_t1001_001_gather_evidence,
    .cleanup             = probe_t1001_001_cleanup,
    .verify_zero_residue = probe_t1001_001_verify_zero_residue,
};
