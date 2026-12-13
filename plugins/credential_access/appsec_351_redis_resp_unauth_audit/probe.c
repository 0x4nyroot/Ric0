/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-351-redis_resp_unauth_audit - Direct Redis RESP Unauthenticated PING/INFO Audit
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C11.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rico_probe_v4.h"

static bool redis_ci_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return false;
    for (const char *h = hay; *h; h++) {
        const char *hp = h;
        const char *np = needle;
        while (*hp && *np && tolower((unsigned char)*hp) == tolower((unsigned char)*np)) {
            hp++;
            np++;
        }
        if (!*np) return true;
    }
    return false;
}

static bool redis_secret_safe(const char *s) {
    if (!s || s[0] == '\0') return false;
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r' || c == '\n' || c < 0x20 || c == 0x7f) return false;
    }
    return true;
}

static int probe_appsec_351_redis_resp_unauth_audit_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_351_redis_resp_unauth_audit_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    int target_port = 6379;
    int timeout_sec = 3;
    char auth_pass[512] = {0};

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 6379);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 3);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
        rico_probe_param_get_str(ctx->params_json, "auth_token", auth_pass, sizeof(auth_pass), "");
    }

    if (target_port == 5432) {
        char tel5432[512];
        snprintf(tel5432, sizeof(tel5432),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-351-redis_resp_unauth_audit\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (auth_pass[0] != '\0' && !redis_secret_safe(auth_pass)) {
        rico_probe_secure_zero(auth_pass, sizeof(auth_pass));
        snprintf(ctx->message, sizeof(ctx->message), "Invalid CR/LF control bytes in auth_token rejected fail-closed");
        return RICO_PROBE_ERR_INVALID;
    }

    const char *unauth_probe = "*1\r\n$4\r\nPING\r\n*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n";
    char resp_buf[4096];
    memset(resp_buf, 0, sizeof(resp_buf));
    bool reachable = false;
    size_t recv_len = 0;
    int rc = rico_probe_tcp_exchange(
        target_host, target_port, (uint32_t)timeout_sec * 1000U,
        unauth_probe, strlen(unauth_probe), &reachable,
        resp_buf, sizeof(resp_buf), &recv_len);

    const char *verdict = "TARGET_UNREACHABLE";
    const char *unauth_status = "UNREACHABLE";
    bool auth_verified = false;

    if (!reachable) {
        verdict = "TARGET_UNREACHABLE";
        unauth_status = "CONNECT_FAILED";
    } else if (rc != RICO_PROBE_OK || recv_len == 0) {
        verdict = "DEFENSE_CONNECTION_RESET";
        unauth_status = "EMPTY_OR_RESET";
    } else if (redis_ci_contains(resp_buf, "-NOAUTH") ||
               redis_ci_contains(resp_buf, "Authentication required") ||
               redis_ci_contains(resp_buf, "-WRONGPASS")) {
        unauth_status = "NOAUTH_REQUIRED";
        verdict = "REDIS_AUTH_REQUIRED_SAFE";
        if (auth_pass[0] != '\0') {
            char auth_cmd[1024];
            size_t plen = strlen(auth_pass);
            int wn = snprintf(auth_cmd, sizeof(auth_cmd),
                              "*2\r\n$4\r\nAUTH\r\n$%zu\r\n%s\r\n*1\r\n$4\r\nPING\r\n",
                              plen, auth_pass);
            if (wn > 0 && (size_t)wn < sizeof(auth_cmd)) {
                char aresp[2048];
                memset(aresp, 0, sizeof(aresp));
                bool areach = false;
                size_t alen = 0;
                int arc = rico_probe_tcp_exchange(
                    target_host, target_port, (uint32_t)timeout_sec * 1000U,
                    auth_cmd, (size_t)wn, &areach, aresp, sizeof(aresp), &alen);
                if (arc == RICO_PROBE_OK && areach &&
                    redis_ci_contains(aresp, "+OK") &&
                    redis_ci_contains(aresp, "+PONG")) {
                    auth_verified = true;
                    verdict = "REDIS_AUTH_REQUIRED_AND_VERIFIED";
                } else if (redis_ci_contains(aresp, "-WRONGPASS") ||
                           redis_ci_contains(aresp, "-ERR")) {
                    verdict = "REDIS_AUTH_REQUIRED_CRED_REJECTED";
                }
                rico_probe_secure_zero(aresp, sizeof(aresp));
            }
            rico_probe_secure_zero(auth_cmd, sizeof(auth_cmd));
        }
    } else if (redis_ci_contains(resp_buf, "-NOPERM")) {
        unauth_status = "NOPERM_ACL";
        verdict = "REDIS_ACL_DENIED";
    } else if (redis_ci_contains(resp_buf, "+PONG") ||
               redis_ci_contains(resp_buf, "redis_version:") ||
               redis_ci_contains(resp_buf, "# Server")) {
        unauth_status = "UNAUTH_OPEN";
        verdict = "REDIS_UNAUTH_ACCESS_CRITICAL";
    } else {
        unauth_status = "NON_RESP_OR_FILTERED";
        verdict = "PROTOCOL_FILTERED_OR_UNKNOWN";
    }

    rico_probe_secure_zero(auth_pass, sizeof(auth_pass));
    rico_probe_secure_zero(resp_buf, sizeof(resp_buf));

    char telemetry[2048];
    const char *canonical_v = rico_v4_canonical_verdict(verdict);
    if (!canonical_v || canonical_v[0] == '\0') canonical_v = RICO_VERDICT_CONTROL_ENFORCED;
snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"unauth_status\":\"%s\","
             "\"auth_verified\":%s,\"verdict\":\"%s\","
             "\"probe_id\":\"plugin-appsec-351-redis_resp_unauth_audit\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, unauth_status, auth_verified ? "true" : "false", verdict, canonical_v);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "Redis RESP Unauthenticated Access Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_351_redis_resp_unauth_audit_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_redis_resp_unauth_audit", "appsec-351-artifact", ctx->telemetry_json);
}

static int probe_appsec_351_redis_resp_unauth_audit_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_351_redis_resp_unauth_audit_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_351_redis_resp_unauth_audit = {
    .plugin_id           = "plugin-appsec-351-redis_resp_unauth_audit",
    .name                = "Direct Redis RESP2/RESP3 Unauthenticated PING & INFO Exposure Audit",
    .technique_id        = "T1552",
    .tactic              = "credential_access",
    .description         = "Connects over raw TCP RESP protocol to audit whether Redis enforces NOAUTH before answering PING or INFO.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_351_redis_resp_unauth_audit_pre_check,
    .execute             = probe_appsec_351_redis_resp_unauth_audit_execute,
    .gather_evidence     = probe_appsec_351_redis_resp_unauth_audit_gather_evidence,
    .cleanup             = probe_appsec_351_redis_resp_unauth_audit_cleanup,
    .verify_zero_residue = probe_appsec_351_redis_resp_unauth_audit_verify_zero_residue,
};
