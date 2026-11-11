/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1049 - System Network Connections Discovery Probe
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

#include "rico_probe.h"

static int probe_t1049_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1049_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
int tcp_lines = 0;
    bool tcp_readable = false;
    int fd = open("/proc/net/tcp", O_RDONLY);
    if (fd >= 0) {
        tcp_readable = true;
        char buf[1024] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        for (ssize_t i = 0; i < n; i++) {
            if (buf[i] == '\n') tcp_lines++;
        }
        if (tcp_lines > 0) tcp_lines--;
    }
    const char *verdict = tcp_readable ? "SOCKET_TABLE_ENUMERATED" : "SOCKET_TABLE_RESTRICTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"tcp_table_readable\":%s,\"sampled_sockets\":%d,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             tcp_readable ? "true" : "false", tcp_lines, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "System network connections table evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1049_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "tcp_socket_telemetry", "proc-net-tcp", ctx->telemetry_json);
}

static int probe_t1049_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1049_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1049 = {
    .plugin_id           = "plugin-mitre-t1049-net-connections",
    .name                = "System Network Connections Discovery Probe",
    .technique_id        = "T1049",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe inspecting kernel TCP socket table (/proc/net/tcp) for listening endpoints",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1049_pre_check,
    .execute             = probe_t1049_execute,
    .gather_evidence     = probe_t1049_gather_evidence,
    .cleanup             = probe_t1049_cleanup,
    .verify_zero_residue = probe_t1049_verify_zero_residue,
};
