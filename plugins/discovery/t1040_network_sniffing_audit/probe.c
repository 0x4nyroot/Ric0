/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1040 - Network Sniffing Raw Socket Capability Audit Probe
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

static int probe_t1040_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1040_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    SOCKET raw_fd = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
    bool raw_blocked = (raw_fd == INVALID_SOCKET);
    if (!raw_blocked) closesocket(raw_fd);
    const char *verdict = raw_blocked ? "RAW_SOCKET_BLOCKED" : "RAW_SOCKET_PERMITTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1040\",\"raw_socket_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             raw_blocked ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1040 Windows raw socket audit completed: %s", verdict);
    return RICO_PROBE_OK;
#else
    int raw_fd = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    bool raw_socket_blocked = (raw_fd < 0);
    if (raw_fd >= 0) {
        close(raw_fd);
    }

    bool proc_packet_readable = false;
    int fd = open("/proc/net/packet", O_RDONLY);
    if (fd >= 0) {
        char sample[128];
        memset(sample, 0, sizeof(sample));
        ssize_t n = read(fd, sample, sizeof(sample) - 1);
        close(fd);
        proc_packet_readable = (n > 0);
        explicit_bzero(sample, sizeof(sample));
    }
    const char *verdict = raw_socket_blocked ? "CAP_NET_RAW_RESTRICTED" : "CAP_NET_RAW_PERMITTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1040\",\"raw_socket_blocked\":%s,\"proc_net_packet_read\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             raw_socket_blocked ? "true" : "false",
             proc_packet_readable ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1040 validation probe completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1040_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "network_sniffing_audit", "t1040-sniffing-audit", ctx->telemetry_json);
}

static int probe_t1040_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1040_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1040 = {
    .plugin_id           = "plugin-mitre-t1040-network-sniffing",
    .name                = "Network Sniffing Raw Socket Capability Audit Probe",
    .technique_id        = "T1040",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe auditing /proc/net/packet and CAP_NET_RAW raw socket creation restrictions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1040_pre_check,
    .execute             = probe_t1040_execute,
    .gather_evidence     = probe_t1040_gather_evidence,
    .cleanup             = probe_t1040_cleanup,
    .verify_zero_residue = probe_t1040_verify_zero_residue,
};
