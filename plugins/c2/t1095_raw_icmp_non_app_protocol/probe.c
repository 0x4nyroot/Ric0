/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1095 - Non-Application Layer Protocol Raw ICMP Socket Guardrail Probe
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

#if defined(_WIN32)
#include <winsock2.h>
#include <windows.h>
#else
#include <sys/socket.h>
#include <netinet/in.h>
#endif

#include "rico_probe.h"

static int probe_t1095_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1095_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    SOCKET s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    bool raw_icmp_blocked = (s == INVALID_SOCKET);
    int wsa_err = raw_icmp_blocked ? WSAGetLastError() : 0;
    if (!raw_icmp_blocked) closesocket(s);
    const char *verdict = raw_icmp_blocked ? "RAW_ICMP_BLOCKED" : "RAW_ICMP_PERMITTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1095\","
             "\"raw_icmp_blocked\":%s,\"wsa_error\":%d,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             raw_icmp_blocked ? "true" : "false", wsa_err, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1095 Windows raw ICMP socket audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    errno = 0;
    int raw_fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    bool raw_icmp_blocked = (raw_fd < 0);
    int raw_errno = raw_icmp_blocked ? errno : 0;
    if (raw_fd >= 0) close(raw_fd);

    char pg_range[64];
    memset(pg_range, 0, sizeof(pg_range));
    size_t pg_len = 0;
    if (rico_probe_read_text_bounded("/proc/sys/net/ipv4/ping_group_range", pg_range, sizeof(pg_range), &pg_len) == 0 && pg_len > 0) {
        char *nl = strchr(pg_range, '\n');
        if (nl) *nl = '\0';
    }
    char safe_pg[64];
    rico_probe_sanitize_json_ascii(pg_range[0] ? pg_range : "unknown", safe_pg, sizeof(safe_pg));

    const char *verdict = raw_icmp_blocked ? "RAW_ICMP_CAP_NET_RAW_BLOCKED" : "RAW_ICMP_SOCKET_PERMITTED";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1095\",\"raw_icmp_blocked\":%s,\"raw_icmp_errno\":%d,"
             "\"ping_group_range\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             raw_icmp_blocked ? "true" : "false", raw_errno, safe_pg, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1095 Non-app raw ICMP socket guardrail audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1095_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "raw_icmp_protocol_audit", "t1095-raw-icmp", ctx->telemetry_json);
}

static int probe_t1095_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1095_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1095 = {
    .plugin_id           = "plugin-mitre-t1095-raw-icmp-protocol",
    .name                = "Non-Application Layer Protocol Raw ICMP Socket Guardrail Probe",
    .technique_id        = "T1095",
    .tactic              = "c2",
    .description         = "In-memory atomic probe auditing SOCK_RAW IPPROTO_ICMP creation permissions and net.ipv4.ping_group_range sysctl restrictions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1095_pre_check,
    .execute             = probe_t1095_execute,
    .gather_evidence     = probe_t1095_gather_evidence,
    .cleanup             = probe_t1095_cleanup,
    .verify_zero_residue = probe_t1095_verify_zero_residue,
};
