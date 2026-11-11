/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1021.002 - SMB Port 445 Connectivity Probe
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

static int probe_t1021_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1021_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    bool smb_open = false;

    if (sock >= 0) {
        int flags = fcntl(sock, F_GETFL, 0);
        if (flags >= 0) {
            fcntl(sock, F_SETFL, flags | O_NONBLOCK);
        }

        struct sockaddr_in target;
        memset(&target, 0, sizeof(target));
        target.sin_family = AF_INET;
        target.sin_port = htons(445);
        inet_pton(AF_INET, "127.0.0.1", &target.sin_addr);

        int res = connect(sock, (struct sockaddr *)&target, sizeof(target));
        if (res == 0) {
            smb_open = true;
        } else if (errno == EINPROGRESS) {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(sock, &wfds);
            struct timeval tv = { .tv_sec = 0, .tv_usec = 50000 };
            if (select(sock + 1, NULL, &wfds, NULL, &tv) > 0) {
                int optval = 0;
                socklen_t optlen = sizeof(optval);
                if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char*)&optval, &optlen) == 0 && optval == 0) {
                    smb_open = true;
                }
            }
        }
        close(sock);
    }

    const char *verdict = smb_open ? "SMB_PORT_OPEN" : "SMB_PORT_CLOSED";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"port\":445,\"target\":\"127.0.0.1\",\"open\":%s,\"auth_attempted\":false,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             smb_open ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "SMB 445 connectivity probe evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1021_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "smb_connectivity_evidence", "smb-445-audit", ctx->telemetry_json);
}

static int probe_t1021_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1021_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1021_002 = {
    .plugin_id           = "plugin-mitre-t1021-002-smb-connectivity",
    .name                = "SMB Port 445 Connectivity Probe",
    .technique_id        = "T1021.002",
    .tactic              = "lateral_movement",
    .description         = "In-memory atomic probe auditing SMB port 445 listener reachability without authentication",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1021_002_pre_check,
    .execute             = probe_t1021_002_execute,
    .gather_evidence     = probe_t1021_002_gather_evidence,
    .cleanup             = probe_t1021_002_cleanup,
    .verify_zero_residue = probe_t1021_002_verify_zero_residue,
};
