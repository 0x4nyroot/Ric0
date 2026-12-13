/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-112-session_fixation_auth - Web Session Fixation Post-Authentication Canary
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C.
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif
#include "rico_probe_v4.h"

static int probe_appsec_112_session_fixation_auth_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_112_session_fixation_auth_execute(rico_probe_ctx_t *ctx) {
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

    if (target_port == 5432) {
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden PostgreSQL port 5432 rejected fail-closed");
        rico_probe_set_telemetry(ctx, "{\"target_port\":5432,\"verdict\":\"SCOPE_VIOLATION\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}");
        return RICO_PROBE_OK;
    }

    char resolved_path[512] = {0};
    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/auth/login", resolved_path, sizeof(resolved_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter");
        return RICO_PROBE_ERR_INVALID;
    }

    char escaped_path[1024] = {0};
    rico_probe_json_escape(resolved_path, strlen(resolved_path), escaped_path, sizeof(escaped_path));

    int http_status = 0;
    const char *verdict = "TARGET_UNREACHABLE";

    /* Synthetic authentication payload carrying pre-set attacker session cookie */
    const char *post_body = "{\"username\":\"canary_user_112\",\"password\":\"ValidPass123!\"}";
    size_t body_len = strlen(post_body);

    char req_buf[3072];
    const char *host_hdr = (strcmp(target_host, "127.0.0.1") != 0 && strcmp(target_host, "localhost") != 0) ? target_host : "localhost";
    int req_len = snprintf(req_buf, sizeof(req_buf),
                           "POST %s HTTP/1.1\r\n"
                           "Host: %s\r\n"
                           "Cookie: sessionid=canary_fixed_preauth_sess_112; sid=canary_fixed_preauth_sess_112\r\n"
                           "Content-Type: application/json\r\n"
                           "Content-Length: %zu\r\n"
                           "Connection: close\r\n\r\n"
                           "%s",
                           resolved_path, host_hdr, body_len, post_body);

    if (req_len < 0 || (size_t)req_len >= sizeof(req_buf)) {
        snprintf(ctx->message, sizeof(ctx->message), "Constructed HTTP request exceeds buffer capacity");
        return RICO_PROBE_ERR_INVALID;
    }

    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    int ex_rc = rico_probe_http_exchange(target_host, target_port, req_buf, 2, &resp);

    if (ex_rc == RICO_PROBE_OK && resp.connection_success) {
        http_status = resp.http_status;
        /* Strict Fail-Closed Evaluation Order */
        if (http_status == 404) {
            verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
        } else if (http_status == 429) {
            verdict = RICO_VERDICT_RATE_LIMITED_429;
        } else if (http_status == 422) {
            verdict = "INVALID_ID_FORMAT_REJECTED_422";
        } else if (http_status == 400 || http_status == 401 || http_status == 403 || http_status == 405) {
            verdict = "SESSION_AUTH_REJECTED";
        } else if (http_status == 200 || http_status == 201) {
            if (strstr(resp.resp_buf, "Set-Cookie:") != NULL || strstr(resp.resp_buf, "set-cookie:") != NULL) {
                if (strstr(resp.resp_buf, "canary_fixed_preauth_sess_112") != NULL) {
                    verdict = "SESSION_FIXATION_VULNERABLE";
                } else {
                    verdict = "SESSION_ROTATED_SECURE";
                }
            } else {
                verdict = "SESSION_FIXATION_NO_NEW_COOKIE";
                char verify_path[512] = {0};
                if (ctx->params_json && rico_probe_param_get_str(ctx->params_json, "verify_path", verify_path, sizeof(verify_path), "") == RICO_PROBE_OK &&
                    verify_path[0] == '/') {
                    char vreq[1024];
                    int vlen = snprintf(vreq, sizeof(vreq),
                                        "GET %s HTTP/1.1\r\nHost: %s\r\nCookie: sessionid=canary_fixed_preauth_sess_112; sid=canary_fixed_preauth_sess_112\r\nConnection: close\r\n\r\n",
                                        verify_path, host_hdr);
                    if (vlen > 0 && (size_t)vlen < sizeof(vreq)) {
                        rico_probe_http_response_t vresp;
                        memset(&vresp, 0, sizeof(vresp));
                        if (rico_probe_http_exchange_unbound(target_host, target_port, vreq, 2, &vresp) == RICO_PROBE_OK &&
                            vresp.connection_success && vresp.http_status >= 200 && vresp.http_status < 300 &&
                            !rico_v4_body_is_rejection(vresp.resp_buf)) {
                            verdict = "SESSION_FIXATION_VULNERABLE";
                        }
                        rico_probe_secure_zero(&vresp, sizeof(vresp));
                    }
                    rico_probe_secure_zero(vreq, sizeof(vreq));
                }
                rico_probe_secure_zero(verify_path, sizeof(verify_path));
            }
        } else {
            verdict = "SESSION_STATUS_UNEXPECTED";
        }
    } else if (resp.timeout_or_reset) {
        verdict = "DEFENSE_CONNECTION_RESET";
        http_status = 0;
    }

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-appsec-112-session_fixation_auth\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, escaped_path, http_status, verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Web Session Fixation Post-Authentication Canary evaluated: %s", verdict);

    rico_probe_secure_zero(req_buf, sizeof(req_buf));

    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_112_session_fixation_auth_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_session_fixation_auth", "appsec-112-artifact", ctx->telemetry_json);
}

static int probe_appsec_112_session_fixation_auth_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_112_session_fixation_auth_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_112_session_fixation_auth = {
    .plugin_id           = "plugin-appsec-112-session_fixation_auth",
    .name                = "Web Session Fixation Post-Authentication Canary",
    .technique_id        = "T1539",
    .tactic              = "credential_access",
    .description         = "Audits web authentication endpoint session rotation to detect session fixation vulnerabilities",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_112_session_fixation_auth_pre_check,
    .execute             = probe_appsec_112_session_fixation_auth_execute,
    .gather_evidence     = probe_appsec_112_session_fixation_auth_gather_evidence,
    .cleanup             = probe_appsec_112_session_fixation_auth_cleanup,
    .verify_zero_residue = probe_appsec_112_session_fixation_auth_verify_zero_residue,
};
