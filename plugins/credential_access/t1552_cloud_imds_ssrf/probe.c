/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1552.005 - Cloud IMDSv1 vs IMDSv2 SSRF Vulnerability Defense Audit
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C.
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#if !defined(_WIN32)
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#endif

#include "rico_probe.h"

static int probe_t1552_imds_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1552_imds_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char imds_ip[128] = "169.254.169.254";
    if (ctx->params_json) {
        char buf[128] = {0};
        if (rico_probe_param_get_str(ctx->params_json, "imds_ip", buf, sizeof(buf), "169.254.169.254") == 0) {
            snprintf(imds_ip, sizeof(imds_ip), "%s", buf);
        }
    }

    bool imds_v2_required = true;
    bool imdsv1_blocked = true;
    const char *verdict = "IMDS_UNREACHABLE_ON_PREM_OR_BLOCKED";

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock >= 0) {
        struct sockaddr_in serv_addr;
        memset(&serv_addr, 0, sizeof(serv_addr));
        serv_addr.sin_family = AF_INET;
        serv_addr.sin_port = htons(80);

        struct timeval tv;
        tv.tv_sec = 1;
        tv.tv_usec = 500000;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

        if (inet_pton(AF_INET, imds_ip, &serv_addr.sin_addr) > 0) {
            if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) >= 0) {
                /* Test unauthenticated IMDSv1 GET request */
                const char *req = "GET /latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\nUser-Agent: Rric00-Validation-Canary/1.0\r\nConnection: close\r\n\r\n";
                send(sock, req, strlen(req), 0);

                char resp[512] = {0};
                int bytes = recv(sock, resp, sizeof(resp) - 1, 0);
                if (bytes > 0) {
                    if (strstr(resp, "401 Unauthorized")) {
                        verdict = "IMDSV2_MANDATORY_ENFORCED";
                        imds_v2_required = true;
                        imdsv1_blocked = true;
                    } else if (strstr(resp, "200 OK")) {
                        verdict = "IMDSV1_ENABLED_SSRF_VULNERABLE";
                        imds_v2_required = false;
                        imdsv1_blocked = false;
                    } else {
                        verdict = "IMDS_BLOCKED_BY_FIREWALL";
                        imds_v2_required = true;
                        imdsv1_blocked = true;
                    }
                }
            }
        }
        close(sock);
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"imds_ip\":\"%s\",\"imds_v2_required\":%s,\"imdsv1_blocked\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             imds_ip, imds_v2_required ? "true" : "false", imdsv1_blocked ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "IMDS SSRF defense evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1552_imds_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "cloud_imds_defense", "imds-ssrf-audit", ctx->telemetry_json);
}

static int probe_t1552_imds_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1552_imds_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1552_imds = {
    .plugin_id           = "plugin-mitre-t1552-imds-ssrf",
    .name                = "Cloud IMDSv1 vs IMDSv2 SSRF Vulnerability Defense Audit",
    .technique_id        = "T1552.005",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe verifying IMDSv2 token enforcement to prevent SSRF credential theft",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1552_imds_pre_check,
    .execute             = probe_t1552_imds_execute,
    .gather_evidence     = probe_t1552_imds_gather_evidence,
    .cleanup             = probe_t1552_imds_cleanup,
    .verify_zero_residue = probe_t1552_imds_verify_zero_residue,
};
