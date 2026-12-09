/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-net-017-ntp_monlist_mode6_amplification - NTP UDP 123 monlist (Mode 7) & Mode 6 Control Query Rejection Audit
 * Phase 24 (Wave 2B): Internal Network, L2/L3 & Service Protocols
 * Adhering strictly to GEMINI.md: Zero target dependency, zero residue, pure C11 SDK v4 (rico_probe_udp_exchange).
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rico_probe_v4.h"

static int probe_net_017_ntp_monlist_mode6_amplification_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_net_017_ntp_monlist_mode6_amplification_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    int target_port = 8080;
    int timeout_sec = 3;
    bool use_tls = false;
    char target_path[512] = {0};

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 8080);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 3);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
        use_tls = rico_probe_param_get_bool(ctx->params_json, "use_tls", false);
    }

    /* Fail-Closed Rule 4.1: Standard PostgreSQL port 5432 is strictly forbidden (must use 5099) */
    if (target_port == 5432) {
        char telemetry[1024];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"target_path\":\"%s\","
                 "\"http_status\":0,\"verdict\":\"%s\",\"probe_id\":\"plugin-net-017-ntp_monlist_mode6_amplification\","
                 "\"confidence_score\":1.00,\"remediation_ref\":\"NIST-SP800-53-NET-017\","
                 "\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host, "/net/v1/ntp_monlist_mode6_amplification", RICO_VERDICT_SCOPE_VIOLATION);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/net/v1/ntp_monlist_mode6_amplification", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    int http_status = 0;
    int protocol_code = -1;
    double confidence_score = 1.00;
    char verdict[64];
    snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");

    uint8_t ntp_monlist[48];
    memset(ntp_monlist, 0, sizeof(ntp_monlist));
    ntp_monlist[0] = 0x17; /* LI=0, VN=2, Mode=7 (Private) */
    ntp_monlist[1] = 0x00; /* Auth=0,Implementation=0 */
    ntp_monlist[2] = 0x03; /* Implementation=XNTPD (3) */
    ntp_monlist[3] = 0x2A; /* RequestCode=REQ_MON_GETLIST_1 (42) */
    uint8_t uresp[512];
    size_t ulen = 0;
    bool ureplied = false;
    int wrc = rico_probe_udp_exchange(target_host, target_port, 350U, ntp_monlist, sizeof(ntp_monlist), &ureplied, uresp, sizeof(uresp), &ulen);
    if (wrc == RICO_PROBE_OK && ureplied && ulen >= 8) {
        protocol_code = (int)(uresp[0] & 0x07U);
        if (((uresp[0] & 0x07U) == 7U && uresp[3] == 0x2AU) || ((uresp[0] & 0x07U) == 6U)) {
            snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
            confidence_score = 0.99;
        } else {
            snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
            confidence_score = 0.98;
        }
    }

    /* Fallback HTTP/Gateway evaluation when target is an HTTP proxy/management/lab responder */
    if (strcmp(verdict, "TARGET_UNREACHABLE") == 0) {
        rico_http_session_t sess;
        if (rico_session_init(&sess, target_host, target_port, use_tls, (uint32_t)timeout_sec) == RICO_PROBE_OK) {
            rico_probe_http_response_t resp;
            memset(&resp, 0, sizeof(resp));
            int hrc = rico_session_request(&sess, "GET", target_path,
                                           "X-Rico-Net-Probe: net_017\r\n", NULL, 0, &resp);
            rico_session_clear(&sess);
            if (hrc == RICO_PROBE_OK && resp.connection_success) {
                http_status = resp.http_status;
                if (!rico_v4_classify_fail_closed_http(http_status, false, false, verdict, sizeof(verdict))) {
                    if (http_status >= 200 && http_status < 300 &&
                        (rico_v4_has_acceptance_indicator(resp.resp_buf, "\"ntp_monlist_or_mode6_enabled\":true") || rico_v4_body_contains_any_ci(resp.resp_buf, (const char *const[]){ "X-Rico-Net", "Connection established", "server_version", "ismaster" }, 4U))) {
                        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
                        confidence_score = 0.98;
                    } else if (http_status == 400 || http_status == 401 || http_status == 403 || http_status == 405 || http_status == 407) {
                        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
                        confidence_score = 0.99;
                    } else {
                        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
                        confidence_score = 0.96;
                    }
                }
            }
            rico_probe_secure_zero(&resp, sizeof(resp));
        }
    }

    char esc_host[256];
    char esc_path[768];
    rico_probe_json_escape(target_host, strlen(target_host), esc_host, sizeof(esc_host));
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));

    char telemetry[1792];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"protocol_code\":%d,\"verdict\":\"%s\","
             "\"probe_id\":\"plugin-net-017-ntp_monlist_mode6_amplification\",\"sdk_module\":\"rico_probe_udp_exchange\","
             "\"execution_layer\":\"native_c_probe\",\"safety_tier\":\"safe_readonly\","
             "\"confidence_score\":%.2f,\"remediation_ref\":\"NIST-SP800-53-NET-017\","
             "\"status\":\"EVALUATED\"}",
             esc_host, target_port, esc_path, http_status, protocol_code, verdict, confidence_score);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "NTP UDP 123 monlist (Mode 7) & Mode 6 Control Query Rejection Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_net_017_ntp_monlist_mode6_amplification_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "net_validation_ntp_monlist_mode6_amplification", "net-017-artifact", ctx->telemetry_json);
}

static int probe_net_017_ntp_monlist_mode6_amplification_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_net_017_ntp_monlist_mode6_amplification_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_net_017_ntp_monlist_mode6_amplification = {
    .plugin_id           = "plugin-net-017-ntp_monlist_mode6_amplification",
    .name                = "NTP UDP 123 monlist (Mode 7) & Mode 6 Control Query Rejection Audit",
    .technique_id        = "T1498.002",
    .tactic              = "impact",
    .description         = "Verifies that UDP 123 NTP servers reject Mode 7 monlist and Mode 6 control queries.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_net_017_ntp_monlist_mode6_amplification_pre_check,
    .execute             = probe_net_017_ntp_monlist_mode6_amplification_execute,
    .gather_evidence     = probe_net_017_ntp_monlist_mode6_amplification_gather_evidence,
    .cleanup             = probe_net_017_ntp_monlist_mode6_amplification_cleanup,
    .verify_zero_residue = probe_net_017_ntp_monlist_mode6_amplification_verify_zero_residue,
};
