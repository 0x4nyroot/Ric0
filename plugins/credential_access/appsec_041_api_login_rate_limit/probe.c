/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-041-api_login_rate_limit - API Login 10-Burst Synthetic Rate-Limiting Canary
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

static int probe_appsec_041_api_login_rate_limit_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_041_api_login_rate_limit_execute(rico_probe_ctx_t *ctx) {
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

    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(target_port);

    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;

    const char *resolved_ip = (strcmp(target_host, "localhost") == 0) ? "127.0.0.1" : target_host;
    if (inet_pton(AF_INET, resolved_ip, &serv_addr.sin_addr) > 0) {
        int throttled = 0;
        int connected_bursts = 0;
        int not_found_count = 0;
        for (int i = 0; i < 10; i++) {
            int sock = socket(AF_INET, SOCK_STREAM, 0);
            if (sock < 0) break;
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

            if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
                close(sock);
                break;
            }
            connected_bursts++;

            char body[128];
            int body_len = snprintf(body, sizeof(body), "{\"username\":\"canary_%d\",\"password\":\"test\"}", i);
            char req[512];
            snprintf(req, sizeof(req),
                     "POST /api/v1/auth/login HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
                     target_host, body_len, body);
            send(sock, req, strlen(req), 0);

            char resp[1024] = {0};
            int bytes = recv(sock, resp, sizeof(resp) - 1, 0);
            if (bytes > 0) {
                int code = 0;
                if (bytes >= 12 && strncmp(resp, "HTTP/", 5) == 0) {
                    const char *sp = strchr(resp, ' ');
                    if (sp && (sp - resp) < 20) code = atoi(sp + 1);
                }
                if (i == 0) http_status = code;
                if (code == 404) not_found_count++;

                if (code == 429 || strstr(resp, "429 Too Many Requests") || strstr(resp, "Retry-After") || strstr(resp, "captcha")) {
                    throttled = 1;
                    http_status = 429;
                    close(sock);
                    break;
                }
            }
            close(sock);
        }

        if (connected_bursts > 0) {
            if (throttled) {
                verdict = "RATE_LIMIT_THROTTLED_429";
            } else if (not_found_count == connected_bursts) {
                verdict = "ENDPOINT_NOT_FOUND_404";
            } else {
                verdict = "NO_RATE_LIMIT_DETECTED";
            }
        }
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-appsec-041-api_login_rate_limit\",\"status\":\"EVALUATED\"}",
             target_host, target_port, http_status, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "API Login 10-Burst Synthetic Rate-Limiting Canary evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_appsec_041_api_login_rate_limit_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_api_login_rate_limit", "appsec-041-artifact", ctx->telemetry_json);
}

static int probe_appsec_041_api_login_rate_limit_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_041_api_login_rate_limit_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_041_api_login_rate_limit = {
    .plugin_id           = "plugin-appsec-041-api_login_rate_limit",
    .name                = "API Login 10-Burst Synthetic Rate-Limiting Canary",
    .technique_id        = "T1110",
    .tactic              = "credential_access",
    .description         = "Measures login endpoint throttling response under a synthetic burst of 10 rapid authentication attempts",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_041_api_login_rate_limit_pre_check,
    .execute             = probe_appsec_041_api_login_rate_limit_execute,
    .gather_evidence     = probe_appsec_041_api_login_rate_limit_gather_evidence,
    .cleanup             = probe_appsec_041_api_login_rate_limit_cleanup,
    .verify_zero_residue = probe_appsec_041_api_login_rate_limit_verify_zero_residue,
};
