/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1205.002 - Traffic Signaling: Socket Filters / eBPF Hardening Audit Probe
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
#include <stdbool.h>
#if !defined(_WIN32)
#include <unistd.h>
#include <sys/socket.h>
#endif

#include "rico_probe.h"

static int probe_t1205_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1205_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t bfe_start = 0;
    bool bfe_ok = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\BFE",
        "Start", &bfe_start) == RICO_PROBE_OK);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Winsock");
    const char *verdict = (reg_st == RICO_PATH_WRITABLE) ? "WINSOCK_FILTER_REG_WRITABLE" : "WFP_BPF_HARDENED";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1205.002\","
             "\"bfe_present\":%s,\"bfe_start\":%u,\"reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             bfe_ok ? "true" : "false", (unsigned int)bfe_start,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1205.002 Windows WFP/Winsock filter audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/kernel/unprivileged_bpf_disabled", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/net/core/bpf_jit_enable", &p2_exists, &p2_blocked);

    int unpriv_bpf = -1, jit_enable = -1, jit_harden = -1;
    (void)rico_probe_read_sysctl_int("/proc/sys/kernel/unprivileged_bpf_disabled", &unpriv_bpf);
    (void)rico_probe_read_sysctl_int("/proc/sys/net/core/bpf_jit_enable", &jit_enable);
    (void)rico_probe_read_sysctl_int("/proc/sys/net/core/bpf_jit_harden", &jit_harden);

    bool raw_packet_allowed = false;
    int rfd = socket(AF_PACKET, SOCK_RAW, 0);
    if (rfd >= 0) {
        raw_packet_allowed = true;
        close(rfd);
    }

    const char *verdict;
    if (raw_packet_allowed || unpriv_bpf == 0 || (jit_enable == 1 && jit_harden == 0)) {
        verdict = "UNPRIVILEGED_BPF_OR_RAW_SOCKET_EXPOSED";
    } else if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "BPF_SYSCTL_WRITABLE_EXPOSURE";
    } else {
        verdict = "SOCKET_FILTER_BPF_HARDENED";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1205.002\",\"unprivileged_bpf_disabled\":%d,"
             "\"bpf_jit_enable\":%d,\"bpf_jit_harden\":%d,\"raw_af_packet_allowed\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             unpriv_bpf, jit_enable, jit_harden, raw_packet_allowed ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1205.002 BPF/Socket filter audit (unpriv_bpf=%d, raw_packet=%s): %s",
             unpriv_bpf, raw_packet_allowed ? "true" : "false", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1205_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "socket_filters_bpf_audit", "t1205-002-socket-filters", ctx->telemetry_json);
}

static int probe_t1205_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1205_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1205_002 = {
    .plugin_id           = "plugin-mitre-t1205-002-socket-filters",
    .name                = "Traffic Signaling: Socket Filters / BPF Filter Audit Probe",
    .technique_id        = "T1205.002",
    .tactic              = "c2",
    .description         = "Empirical probe reading kernel unprivileged_bpf_disabled/bpf_jit sysctl values and testing raw AF_PACKET socket filter capability",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1205_002_pre_check,
    .execute             = probe_t1205_002_execute,
    .gather_evidence     = probe_t1205_002_gather_evidence,
    .cleanup             = probe_t1205_002_cleanup,
    .verify_zero_residue = probe_t1205_002_verify_zero_residue,
};
