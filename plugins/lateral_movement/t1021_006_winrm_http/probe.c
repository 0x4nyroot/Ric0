/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1021.006 - Windows Remote Management (WinRM) HTTP Probe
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
#include <errno.h>
#include <fcntl.h>
#if !defined(_WIN32)
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#endif

#include "rico_probe.h"

static bool check_tcp_port_quick(int port) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return false;

    int flags = fcntl(sock, F_GETFL, 0);
    if (flags >= 0) fcntl(sock, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_in target;
    memset(&target, 0, sizeof(target));
    target.sin_family = AF_INET;
    target.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &target.sin_addr);

    bool is_open = false;
    int res = connect(sock, (struct sockaddr *)&target, sizeof(target));
    if (res == 0) {
        is_open = true;
    } else if (errno == EINPROGRESS) {
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(sock, &wfds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = 40000 };
        if (select(sock + 1, NULL, &wfds, NULL, &tv) > 0) {
            int optval = 0;
            socklen_t optlen = sizeof(optval);
            if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char*)&optval, &optlen) == 0 && optval == 0) {
                is_open = true;
            }
        }
    }
    close(sock);
    return is_open;
}

static int probe_t1021_006_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1021_006_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool port_5985_open = check_tcp_port_quick(5985);
    bool port_5986_open = check_tcp_port_quick(5986);

    const char *verdict = (port_5985_open || port_5986_open) ? "WINRM_LISTENER_ACTIVE" : "WINRM_LISTENER_INACTIVE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"port_5985_http\":%s,\"port_5986_https\":%s,\"target\":\"127.0.0.1\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             port_5985_open ? "true" : "false", port_5986_open ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "WinRM HTTP/HTTPS listener probe evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1021_006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "winrm_http_evidence", "winrm-ports-audit", ctx->telemetry_json);
}

static int probe_t1021_006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1021_006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1021_006 = {
    .plugin_id           = "plugin-mitre-t1021-006-winrm-http",
    .name                = "Windows Remote Management (WinRM) HTTP Probe",
    .technique_id        = "T1021.006",
    .tactic              = "lateral_movement",
    .description         = "In-memory atomic probe auditing WinRM HTTP (5985) and HTTPS (5986) listener reachability",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1021_006_pre_check,
    .execute             = probe_t1021_006_execute,
    .gather_evidence     = probe_t1021_006_gather_evidence,
    .cleanup             = probe_t1021_006_cleanup,
    .verify_zero_residue = probe_t1021_006_verify_zero_residue,
};
