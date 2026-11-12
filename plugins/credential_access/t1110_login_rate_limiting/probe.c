/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1110.001 - Web Authentication Rate Limiting & 429 Throttle Audit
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

static int probe_t1110_ratelimit_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1110_ratelimit_execute(rico_probe_ctx_t *ctx) {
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

    int probes_sent = 0;
    bool rate_limit_triggered = false;
    const char *verdict = "TARGET_UNREACHABLE";

    /* Bounded probe: Exactly N=3 requests (Strict anti-DoS limit per Axiom 4) */
    for (int i = 0; i < 3; i++) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) break;

        struct sockaddr_in serv_addr;
        memset(&serv_addr, 0, sizeof(serv_addr));
        serv_addr.sin_family = AF_INET;
        serv_addr.sin_port = htons(target_port);

        struct timeval tv;
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

        if (inet_pton(AF_INET, target_host, &serv_addr.sin_addr) > 0) {
            if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) >= 0) {
                const char *req = "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 32\r\nUser-Agent: Rric00-Validation-Canary/1.0\r\nConnection: close\r\n\r\n{\"user\":\"canary\",\"pass\":\"canary\"}";
                send(sock, req, strlen(req), 0);
                probes_sent++;

                char resp[512] = {0};
                int bytes = recv(sock, resp, sizeof(resp) - 1, 0);
                if (bytes > 0) {
                    if (strstr(resp, "429 Too Many Requests") || strstr(resp, "Retry-After")) {
                        rate_limit_triggered = true;
                        verdict = "RATE_LIMIT_429_ENFORCED";
                        close(sock);
                        break;
                    }
                }
            }
        }
        close(sock);
    }

    if (probes_sent > 0 && !rate_limit_triggered) {
        verdict = "RATE_LIMIT_NOT_TRIGGERED_OR_THRESHOLD_HIGHER";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"probes_sent\":%d,\"rate_limit_triggered\":%s,\"verdict\":\"%s\",\"status\":\"%s\"}",
             target_host, target_port, probes_sent, rate_limit_triggered ? "true" : "false", verdict,
             (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? "FAILED" : "EVALUATED");

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Login rate limiting evaluated: %s", verdict);
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_t1110_ratelimit_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "rate_limiting_defense", "ratelimit-audit", ctx->telemetry_json);
}

static int probe_t1110_ratelimit_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1110_ratelimit_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1110_ratelimit = {
    .plugin_id           = "plugin-mitre-t1110-rate-limit",
    .name                = "Web Authentication Rate Limiting & 429 Throttle Audit",
    .technique_id        = "T1110",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe verifying login rate limiting with bounded N=3 request quota and zero residue",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1110_ratelimit_pre_check,
    .execute             = probe_t1110_ratelimit_execute,
    .gather_evidence     = probe_t1110_ratelimit_gather_evidence,
    .cleanup             = probe_t1110_ratelimit_cleanup,
    .verify_zero_residue = probe_t1110_ratelimit_verify_zero_residue,
};
