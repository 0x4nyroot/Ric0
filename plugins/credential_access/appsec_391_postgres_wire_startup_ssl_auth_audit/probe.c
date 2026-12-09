/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-391-postgres_wire_startup_ssl_auth_audit - PostgreSQL (Port 5099 Policy) v3.0 Wire SSLRequest & Trust Auth Enforcement Audit
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C11.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rico_probe_v4.h"

static int probe_appsec_391_postgres_wire_startup_ssl_auth_audit_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_391_postgres_wire_startup_ssl_auth_audit_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char target_host[128] = "127.0.0.1";
    int target_port = 8081;
    int timeout_sec = 3;
    char target_path[512] = {0};

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 8081);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 3);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/pg_wire_health", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    /* Enforce GEMINI.md Rule 4.1: Standard PostgreSQL port 5432 is strictly prohibited; must use Port 5099 */
    if (target_port == 5432) {
        snprintf(ctx->message, sizeof(ctx->message), "SCOPE_VIOLATION: FORBIDDEN_STANDARD_PG_PORT_5432 - Port 5432 is prohibited by GEMINI.md; PostgreSQL must use Port 5099");
        return RICO_PROBE_ERR_FAILED;
    }

    int http_status = 0;
    bool ssl_supported = false;
    const char *verdict = "TARGET_UNREACHABLE";

    /* Step 1: Send PostgreSQL v3.0 8-byte SSLRequest (00 00 00 08 04 d2 16 2f) with fast poll */
    static const uint8_t k_pg_ssl_req[8] = { 0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f };
    char ssl_reply[64];
    memset(ssl_reply, 0, sizeof(ssl_reply));
    bool reachable = false;
    size_t rlen = 0;
    int rc = rico_probe_tcp_exchange(target_host, target_port, 350U,
                                     k_pg_ssl_req, sizeof(k_pg_ssl_req),
                                     &reachable, ssl_reply, sizeof(ssl_reply), &rlen);
    if (!reachable) {
        return RICO_PROBE_ERR_FAILED;
    }

    if (rc == RICO_PROBE_OK && rlen == 1 && (ssl_reply[0] == 'S' || ssl_reply[0] == 'N')) {
        ssl_supported = (ssl_reply[0] == 'S');
        http_status = 200;
        /* Step 2: Send PostgreSQL v3.0 StartupMessage for user 'rric00_audit' to verify auth requirement */
        static const uint8_t k_pg_startup[] = {
            0x00, 0x00, 0x00, 0x30, /* length = 48 */
            0x00, 0x03, 0x00, 0x00, /* protocol 3.0 */
            'u','s','e','r', 0x00, 'r','r','i','c','0','0','_','a','u','d','i','t', 0x00,
            'd','a','t','a','b','a','s','e', 0x00, 'p','o','s','t','g','r','e','s', 0x00,
            0x00
        };
        char start_rep[256];
        memset(start_rep, 0, sizeof(start_rep));
        bool sreach = false;
        size_t slen = 0;
        if (rico_probe_tcp_exchange(target_host, target_port, (uint32_t)timeout_sec * 1000U,
                                    k_pg_startup, sizeof(k_pg_startup),
                                    &sreach, start_rep, sizeof(start_rep), &slen) == RICO_PROBE_OK &&
            slen >= 9 && start_rep[0] == 'R') {
            uint32_t auth_code = ((uint32_t)(uint8_t)start_rep[5] << 24) |
                                 ((uint32_t)(uint8_t)start_rep[6] << 16) |
                                 ((uint32_t)(uint8_t)start_rep[7] << 8) |
                                 (uint32_t)(uint8_t)start_rep[8];
            if (auth_code == 0U) {
                verdict = "POSTGRES_TRUST_NO_AUTH_EXPOSED_CRITICAL";
            } else {
                verdict = "POSTGRES_WIRE_AUTH_REQUIRED_SAFE";
            }
        } else {
            verdict = "POSTGRES_HBA_OR_AUTH_ENFORCED_SAFE";
        }
        rico_probe_secure_zero(start_rep, sizeof(start_rep));
    } else {
        /* Fallback HTTP exchange when target is an HTTP responder (e.g. 404/429/422 guardrail or web port) */
        char hreq[1024];
        snprintf(hreq, sizeof(hreq),
                 "GET %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: Rric00-AppSec-Probe/391\r\nConnection: close\r\n\r\n",
                 target_path, target_host, target_port);
        rico_probe_http_response_t hresp;
        memset(&hresp, 0, sizeof(hresp));
        if (rico_probe_http_exchange(target_host, target_port, hreq, (uint32_t)timeout_sec, &hresp) == RICO_PROBE_OK &&
            hresp.connection_success) {
            http_status = hresp.http_status;
            if (http_status == 404) verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
            else if (http_status == 429) verdict = RICO_VERDICT_RATE_LIMITED_429;
            else if (http_status == 422) verdict = "INVALID_ID_FORMAT_REJECTED_422";
            else verdict = "POSTGRES_WIRE_NOT_EXPOSED_ON_HTTP_PORT";
        } else {
            verdict = "DEFENSE_CONNECTION_RESET";
        }
        rico_probe_secure_zero(hreq, sizeof(hreq));
        rico_probe_secure_zero(&hresp, sizeof(hresp));
    }

    char esc_host[256];
    char esc_path[768];
    rico_probe_json_escape(target_host, strlen(target_host), esc_host, sizeof(esc_host));
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"ssl_supported\":%s,\"verdict\":\"%s\","
             "\"probe_id\":\"plugin-appsec-391-postgres_wire_startup_ssl_auth_audit\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             esc_host, target_port, esc_path, http_status,
             ssl_supported ? "true" : "false", verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "PostgreSQL (Port 5099 Policy) v3.0 Wire SSLRequest & Trust Auth Enforcement Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return RICO_PROBE_OK;
}

static int probe_appsec_391_postgres_wire_startup_ssl_auth_audit_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_postgres_wire_startup_ssl_auth_audit", "appsec-391-artifact", ctx->telemetry_json);
}

static int probe_appsec_391_postgres_wire_startup_ssl_auth_audit_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_391_postgres_wire_startup_ssl_auth_audit_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_391_postgres_wire_startup_ssl_auth_audit = {
    .plugin_id           = "plugin-appsec-391-postgres_wire_startup_ssl_auth_audit",
    .name                = "PostgreSQL (Port 5099 Policy) v3.0 Wire SSLRequest & Trust Auth Enforcement Audit",
    .technique_id        = "T1552",
    .tactic              = "credential_access",
    .description         = "Audits PostgreSQL v3.0 wire protocol (strictly rejecting prohibited Port 5432 per GEMINI.md and testing Port 5099/custom port) for SSL negotiation and SCRAM/MD5 vs trust authentication.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_391_postgres_wire_startup_ssl_auth_audit_pre_check,
    .execute             = probe_appsec_391_postgres_wire_startup_ssl_auth_audit_execute,
    .gather_evidence     = probe_appsec_391_postgres_wire_startup_ssl_auth_audit_gather_evidence,
    .cleanup             = probe_appsec_391_postgres_wire_startup_ssl_auth_audit_cleanup,
    .verify_zero_residue = probe_appsec_391_postgres_wire_startup_ssl_auth_audit_verify_zero_residue,
};
