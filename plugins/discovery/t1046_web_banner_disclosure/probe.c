/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1046 - Web Server Software Banner & Version Exposure Audit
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

static int probe_t1046_banner_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1046_banner_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    int target_port = 80;

    if (ctx->params_json) {
        char host_buf[128] = {0};
        if (rico_probe_param_get_str(ctx->params_json, "target_host", host_buf, sizeof(host_buf), "127.0.0.1") == 0) {
            snprintf(target_host, sizeof(target_host), "%s", host_buf);
        }
        target_port = (int)rico_probe_param_get_int(ctx->params_json, "target_port", 80);
    }

    char server_banner[128] = "NONE";
    char powered_by[128] = "NONE";
    bool version_leaked = false;
    const char *verdict = "TARGET_UNREACHABLE";

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock >= 0) {
        struct sockaddr_in serv_addr;
        memset(&serv_addr, 0, sizeof(serv_addr));
        serv_addr.sin_family = AF_INET;
        serv_addr.sin_port = htons(target_port);

        struct timeval tv;
        tv.tv_sec = 2;
        tv.tv_usec = 0;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

        if (inet_pton(AF_INET, target_host, &serv_addr.sin_addr) > 0) {
            if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) >= 0) {
                const char *req = "HEAD / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Rric00-Validation-Canary/1.0\r\nConnection: close\r\n\r\n";
                send(sock, req, strlen(req), 0);

                char resp[1024] = {0};
                int bytes = recv(sock, resp, sizeof(resp) - 1, 0);
                if (bytes > 0) {
                    char *srv = strcasestr(resp, "Server:");
                    if (srv) {
                        srv += 7;
                        while (*srv == ' ') srv++;
                        const char *eol = strpbrk(srv, "\r\n");
                        if (eol) {
                            size_t l = (size_t)(eol - srv);
                            if (l >= sizeof(server_banner)) l = sizeof(server_banner) - 1;
                            strncpy(server_banner, srv, l);
                            server_banner[l] = '\0';
                        }
                    }

                    char *xpow = strcasestr(resp, "X-Powered-By:");
                    if (xpow) {
                        xpow += 13;
                        while (*xpow == ' ') xpow++;
                        const char *eol = strpbrk(xpow, "\r\n");
                        if (eol) {
                            size_t l = (size_t)(eol - xpow);
                            if (l >= sizeof(powered_by)) l = sizeof(powered_by) - 1;
                            strncpy(powered_by, xpow, l);
                            powered_by[l] = '\0';
                        }
                    }

                    version_leaked = (strpbrk(server_banner, "0123456789") != NULL ||
                                      strpbrk(powered_by, "0123456789") != NULL);
                    verdict = version_leaked ? "VERBOSE_VERSION_DISCLOSURE" : "OBFUSCATED_OR_MINIMAL";
                }
            }
        }
        close(sock);
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"server_banner\":\"%s\",\"x_powered_by\":\"%s\",\"version_leaked\":%s,\"verdict\":\"%s\",\"status\":\"%s\"}",
             target_host, target_port, server_banner, powered_by, version_leaked ? "true" : "false", verdict,
             (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? "FAILED" : "EVALUATED");

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Server banner exposure evaluated: %s", verdict);
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_t1046_banner_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "server_banner_disclosure", "web-banner-audit", ctx->telemetry_json);
}

static int probe_t1046_banner_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1046_banner_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1046_banner = {
    .plugin_id           = "plugin-mitre-t1046-web-banner",
    .name                = "Web Server Software Banner & Version Exposure Audit",
    .technique_id        = "T1046",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe auditing Server and X-Powered-By response headers for software version leakage",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1046_banner_pre_check,
    .execute             = probe_t1046_banner_execute,
    .gather_evidence     = probe_t1046_banner_gather_evidence,
    .cleanup             = probe_t1046_banner_cleanup,
    .verify_zero_residue = probe_t1046_banner_verify_zero_residue,
};
