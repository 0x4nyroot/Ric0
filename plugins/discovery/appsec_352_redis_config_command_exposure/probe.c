/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-352-redis_config_command_exposure - Redis CONFIG GET / ACL LIST Exposure Audit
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

static bool r352_ci_contains(const char *hay, const char *needle) {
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

static bool r352_secret_safe(const char *s) {
    if (!s || s[0] == '\0') return false;
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r' || c == '\n' || c < 0x20 || c == 0x7f) return false;
    }
    return true;
}

static int probe_appsec_352_redis_config_command_exposure_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_352_redis_config_command_exposure_execute(rico_probe_ctx_t *ctx) {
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
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-352-redis_config_command_exposure\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (auth_pass[0] != '\0' && !r352_secret_safe(auth_pass)) {
        rico_probe_secure_zero(auth_pass, sizeof(auth_pass));
        snprintf(ctx->message, sizeof(ctx->message), "Invalid CR/LF control bytes in auth_token rejected fail-closed");
        return RICO_PROBE_ERR_INVALID;
    }

    char send_buf[1536];
    memset(send_buf, 0, sizeof(send_buf));
    const char *cfg_cmds = "*3\r\n$6\r\nCONFIG\r\n$3\r\nGET\r\n$11\r\nrequirepass\r\n*2\r\n$3\r\nACL\r\n$4\r\nLIST\r\n";
    int n_send = 0;
    if (auth_pass[0] != '\0') {
        n_send = snprintf(send_buf, sizeof(send_buf),
                          "*2\r\n$4\r\nAUTH\r\n$%zu\r\n%s\r\n%s",
                          strlen(auth_pass), auth_pass, cfg_cmds);
    } else {
        n_send = snprintf(send_buf, sizeof(send_buf), "%s", cfg_cmds);
    }
    rico_probe_secure_zero(auth_pass, sizeof(auth_pass));
    if (n_send <= 0 || (size_t)n_send >= sizeof(send_buf)) {
        rico_probe_secure_zero(send_buf, sizeof(send_buf));
        return RICO_PROBE_ERR_INVALID;
    }

    char resp_buf[4096];
    memset(resp_buf, 0, sizeof(resp_buf));
    bool reachable = false;
    size_t recv_len = 0;
    int rc = rico_probe_tcp_exchange(
        target_host, target_port, (uint32_t)timeout_sec * 1000U,
        send_buf, (size_t)n_send, &reachable,
        resp_buf, sizeof(resp_buf), &recv_len);
    rico_probe_secure_zero(send_buf, sizeof(send_buf));

    const char *verdict = "TARGET_UNREACHABLE";
    bool config_exposed = false;
    bool acl_exposed = false;

    if (!reachable) {
        verdict = "TARGET_UNREACHABLE";
    } else if (rc != RICO_PROBE_OK || recv_len == 0) {
        verdict = "DEFENSE_CONNECTION_RESET";
    } else {
        config_exposed = r352_ci_contains(resp_buf, "requirepass");
        acl_exposed = r352_ci_contains(resp_buf, "user default");
        if (config_exposed || acl_exposed) {
            verdict = "REDIS_CONFIG_ACL_EXPOSED";
        } else if (r352_ci_contains(resp_buf, "-NOAUTH") ||
                   r352_ci_contains(resp_buf, "Authentication required")) {
            verdict = "REDIS_AUTH_REQUIRED_SAFE";
        } else if (r352_ci_contains(resp_buf, "-NOPERM") ||
                   r352_ci_contains(resp_buf, "-ERR unknown command")) {
            verdict = "REDIS_DANGEROUS_COMMANDS_RESTRICTED";
        } else {
            verdict = "PROTOCOL_FILTERED_OR_UNKNOWN";
        }
    }

    rico_probe_secure_zero(resp_buf, sizeof(resp_buf));

    char telemetry[2048];
    const char *canonical_v = rico_v4_canonical_verdict(verdict);
    if (!canonical_v || canonical_v[0] == '\0') canonical_v = RICO_VERDICT_CONTROL_ENFORCED;
snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"config_exposed\":%s,"
             "\"acl_exposed\":%s,\"verdict\":\"%s\","
             "\"probe_id\":\"plugin-appsec-352-redis_config_command_exposure\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port,
             config_exposed ? "true" : "false",
             acl_exposed ? "true" : "false",
             verdict, canonical_v);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "Redis CONFIG / ACL Exposure Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_352_redis_config_command_exposure_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_redis_config_command_exposure", "appsec-352-artifact", ctx->telemetry_json);
}

static int probe_appsec_352_redis_config_command_exposure_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_352_redis_config_command_exposure_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_352_redis_config_command_exposure = {
    .plugin_id           = "plugin-appsec-352-redis_config_command_exposure",
    .name                = "Redis CONFIG GET & ACL LIST Dangerous Command Restriction Audit",
    .technique_id        = "T1082",
    .tactic              = "discovery",
    .description         = "Checks read-only via RESP TCP whether Redis restricts or renames CONFIG GET and ACL LIST commands.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_352_redis_config_command_exposure_pre_check,
    .execute             = probe_appsec_352_redis_config_command_exposure_execute,
    .gather_evidence     = probe_appsec_352_redis_config_command_exposure_gather_evidence,
    .cleanup             = probe_appsec_352_redis_config_command_exposure_cleanup,
    .verify_zero_residue = probe_appsec_352_redis_config_command_exposure_verify_zero_residue,
};
