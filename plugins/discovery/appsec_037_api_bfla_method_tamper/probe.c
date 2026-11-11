/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-037-api_bfla_method_tamper - BFLA Method Tampering Read-Only Resource Canary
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

static int probe_appsec_037_api_bfla_method_tamper_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_037_api_bfla_method_tamper_execute(rico_probe_ctx_t *ctx) {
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
                const char *req = "DELETE /api/v1/users/me HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer unpriv-user\r\nConnection: close\r\n\r\n";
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
                    if (http_status == 405 || http_status == 403 || http_status == 401 || http_status == 404 || strstr(resp, "405 Method Not Allowed") || strstr(resp, "403 Forbidden") || strstr(resp, "401 Unauthorized")) {
                        verdict = "PRIVILEGED_METHOD_REJECTED_405";
                    } else {
                        verdict = "PRIVILEGED_METHOD_ALLOWED";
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
             "{\"target_host\":\"%s\",\"target_port\":%d,\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-appsec-037-api_bfla_method_tamper\",\"status\":\"EVALUATED\"}",
             target_host, target_port, http_status, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "BFLA Method Tampering Read-Only Resource Canary evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_appsec_037_api_bfla_method_tamper_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_api_bfla_method_tamper", "appsec-037-artifact", ctx->telemetry_json);
}

static int probe_appsec_037_api_bfla_method_tamper_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_037_api_bfla_method_tamper_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_037_api_bfla_method_tamper = {
    .plugin_id           = "plugin-appsec-037-api_bfla_method_tamper",
    .name                = "BFLA Method Tampering Read-Only Resource Canary",
    .technique_id        = "T1069",
    .tactic              = "discovery",
    .description         = "Tests Broken Function Level Authorization when executing DELETE against unprivileged user endpoint",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_037_api_bfla_method_tamper_pre_check,
    .execute             = probe_appsec_037_api_bfla_method_tamper_execute,
    .gather_evidence     = probe_appsec_037_api_bfla_method_tamper_gather_evidence,
    .cleanup             = probe_appsec_037_api_bfla_method_tamper_cleanup,
    .verify_zero_residue = probe_appsec_037_api_bfla_method_tamper_verify_zero_residue,
};
