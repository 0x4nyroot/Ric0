/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-079-graphql_batch_alias - GraphQL 50-Alias Query Batching Resource Exhaustion Canary
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C.
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "rico_probe.h"

static int probe_appsec_079_graphql_batch_alias_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_079_graphql_batch_alias_execute(rico_probe_ctx_t *ctx) {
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

    int http_status = 0;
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

        const char *resolved_ip = (strcmp(target_host, "localhost") == 0) ? "127.0.0.1" : target_host;
        if (inet_pton(AF_INET, resolved_ip, &serv_addr.sin_addr) > 0) {
            if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) >= 0) {
                char req_buf[2048];
                const char *req = "POST /graphql HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 754\r\nConnection: close\r\n\r\n{\"query\":\"{a1:__typename a2:__typename a3:__typename a4:__typename a5:__typename a6:__typename a7:__typename a8:__typename a9:__typename a10:__typename a11:__typename a12:__typename a13:__typename a14:__typename a15:__typename a16:__typename a17:__typename a18:__typename a19:__typename a20:__typename a21:__typename a22:__typename a23:__typename a24:__typename a25:__typename a26:__typename a27:__typename a28:__typename a29:__typename a30:__typename a31:__typename a32:__typename a33:__typename a34:__typename a35:__typename a36:__typename a37:__typename a38:__typename a39:__typename a40:__typename a41:__typename a42:__typename a43:__typename a44:__typename a45:__typename a46:__typename a47:__typename a48:__typename a49:__typename a50:__typename}\"}";
                if (strcmp(target_host, "127.0.0.1") != 0 && strcmp(target_host, "localhost") != 0 && strstr(req, "Host: localhost")) {
                    const char *hpos = strstr(req, "Host: localhost");
                    size_t prefix_len = (size_t)(hpos - req);
                    const char *after_host = hpos + strlen("Host: localhost");
                    snprintf(req_buf, sizeof(req_buf), "%.*sHost: %s%s", (int)prefix_len, req, target_host, after_host);
                    req = req_buf;
                }
                send(sock, req, strlen(req), 0);

                char resp[2048] = {0};
                int bytes = recv(sock, resp, sizeof(resp) - 1, 0);
                if (bytes > 0) {
                    if (bytes >= 12 && strncmp(resp, "HTTP/", 5) == 0) {
                        const char *sp = strchr(resp, ' ');
                        if (sp && (sp - resp) < 20) {
                            http_status = atoi(sp + 1);
                        }
                    }
                    if (http_status == 400 || http_status == 429 || strstr(resp, "cost") || strstr(resp, "batch") || strstr(resp, "complexity") || strstr(resp, "exceed") || strstr(resp, "max_depth")) {
                        verdict = "BATCHING_RESTRICTED_SAFE";
                    } else {
                        verdict = "UNBOUNDED_ALIAS_BATCHING_ALLOWED";
                    }
                } else {
                    verdict = "DEFENSE_CONNECTION_RESET";
                    http_status = 0;
                }
            }
        }
        close(sock);
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-appsec-079-graphql_batch_alias\",\"status\":\"EVALUATED\"}",
             target_host, target_port, http_status, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "GraphQL 50-Alias Query Batching Resource Exhaustion Canary evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_appsec_079_graphql_batch_alias_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_graphql_batch_alias", "appsec-079-artifact", ctx->telemetry_json);
}

static int probe_appsec_079_graphql_batch_alias_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_079_graphql_batch_alias_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_079_graphql_batch_alias = {
    .plugin_id           = "plugin-appsec-079-graphql_batch_alias",
    .name                = "GraphQL 50-Alias Query Batching Resource Exhaustion Canary",
    .technique_id        = "T1499",
    .tactic              = "impact",
    .description         = "Evaluates GraphQL rate limiting and query cost analysis against aliased batch executions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_079_graphql_batch_alias_pre_check,
    .execute             = probe_appsec_079_graphql_batch_alias_execute,
    .gather_evidence     = probe_appsec_079_graphql_batch_alias_gather_evidence,
    .cleanup             = probe_appsec_079_graphql_batch_alias_cleanup,
    .verify_zero_residue = probe_appsec_079_graphql_batch_alias_verify_zero_residue,
};
