/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1021.004 - SSH Port 22 Banner Probe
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

static int probe_t1021_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1021_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    bool ssh_open = false;
    char banner[128];
    memset(banner, 0, sizeof(banner));

    if (sock >= 0) {
        (void)rico_probe_set_nonblock(sock);

        struct sockaddr_in target;
        memset(&target, 0, sizeof(target));
        target.sin_family = AF_INET;
        target.sin_port = htons(22);
        inet_pton(AF_INET, "127.0.0.1", &target.sin_addr);

        int res = connect(sock, (struct sockaddr *)&target, sizeof(target));
        bool connected = (res == 0);
        if (!connected && errno == EINPROGRESS) {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(sock, &wfds);
            struct timeval tv = { .tv_sec = 0, .tv_usec = 50000 };
            if (select(sock + 1, NULL, &wfds, NULL, &tv) > 0) {
                int optval = 0;
                socklen_t optlen = sizeof(optval);
                if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char*)&optval, &optlen) == 0 && optval == 0) {
                    connected = true;
                }
            }
        }

        if (connected) {
            ssh_open = true;
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(sock, &rfds);
            struct timeval tv = { .tv_sec = 0, .tv_usec = 50000 };
            if (select(sock + 1, &rfds, NULL, NULL, &tv) > 0) {
                ssize_t n = recv(sock, banner, sizeof(banner) - 1, 0);
                if (n > 0) {
                    banner[n] = '\0';
                    /* Sanitize quotes and control characters for JSON safety */
                    for (ssize_t i = 0; i < n; i++) {
                        if (banner[i] == '"' || banner[i] == '\\' || (unsigned char)banner[i] < 32) {
                            banner[i] = ' ';
                        }
                    }
                    /* Trim trailing spaces and CRLF */
                    while (n > 0 && (banner[n - 1] == ' ' || banner[n - 1] == '\r' || banner[n - 1] == '\n')) {
                        banner[n - 1] = '\0';
                        n--;
                    }
                }
            }
        }
        close(sock);
    }

    char safe_banner[128] = {0};
    rico_probe_sanitize_json_ascii(banner, safe_banner, sizeof(safe_banner));
    const char *verdict = ssh_open ? "SSH_PORT_OPEN" : "SSH_PORT_CLOSED";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"port\":22,\"target\":\"127.0.0.1\",\"open\":%s,\"banner_captured\":%s,\"banner\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             ssh_open ? "true" : "false", (safe_banner[0] != '\0') ? "true" : "false",
             safe_banner, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "SSH port 22 probe evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1021_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ssh_banner_evidence", "ssh-port22-audit", ctx->telemetry_json);
}

static int probe_t1021_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1021_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1021_004 = {
    .plugin_id           = "plugin-mitre-t1021-004-ssh-banner",
    .name                = "SSH Port 22 Banner Probe",
    .technique_id        = "T1021.004",
    .tactic              = "lateral_movement",
    .description         = "In-memory atomic probe reading SSH port 22 banner and closing socket without authentication attempt",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1021_004_pre_check,
    .execute             = probe_t1021_004_execute,
    .gather_evidence     = probe_t1021_004_gather_evidence,
    .cleanup             = probe_t1021_004_cleanup,
    .verify_zero_residue = probe_t1021_004_verify_zero_residue,
};
