/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1001.003 - Protocol Impersonation: TLS Record & OpenSSL Policy Audit Probe
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1001_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1001_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/services", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/protocols", &p2_exists, &p2_blocked);

    static const char *const k_tls_toks[] = { "TLSv1.2", "TLSv1.3", "MinProtocol" };
    bool openssl_min_tls = false;
    (void)rico_probe_scan_file_tokens("/etc/ssl/openssl.cnf", k_tls_toks, 3, &openssl_min_tls, NULL, NULL, 0);

    char host[128] = {0};
    int port = 443;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 443);

    bool live_attempted = false, live_reachable = false, tls_server_hello = false;
    size_t resp_bytes = 0;
    if (port_explicit) {
        /* RFC 5246 minimal TLS 1.2 ClientHello wire record (record hdr + handshake hdr + cipher suites) */
        static const uint8_t k_client_hello[] = {
            0x16, 0x03, 0x01, 0x00, 0x2f,
            0x01, 0x00, 0x00, 0x2b, 0x03, 0x03,
            0x52, 0x49, 0x43, 0x4f, 0x00, 0x01, 0x02, 0x03,
            0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
            0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
            0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x00,
            0x00, 0x04, 0xc0, 0x2f, 0x00, 0x9c,
            0x01, 0x00
        };
        char rbuf[256] = {0};
        live_attempted = true;
        (void)rico_probe_tcp_exchange(host, port, 1500, k_client_hello, sizeof(k_client_hello),
                                      &live_reachable, rbuf, sizeof(rbuf), &resp_bytes);
        tls_server_hello = (resp_bytes >= 3 && (uint8_t)rbuf[0] == 0x16U && (uint8_t)rbuf[1] == 0x03U);
        rico_probe_secure_zero(rbuf, sizeof(rbuf));
        if (!live_reachable) {
            char safe_host[128] = {0};
            rico_probe_sanitize_json_ascii(host, safe_host, sizeof(safe_host));
            char telemetry[512];
            snprintf(telemetry, sizeof(telemetry),
                     "{\"technique_id\":\"T1001.003\",\"live_probe_attempted\":true,"
                     "\"target_host\":\"%s\",\"target_port\":%d,\"target_reachable\":false,"
                     "\"verdict\":\"TARGET_UNREACHABLE\",\"status\":\"FAILED\"}",
                     safe_host, port);
            rico_probe_set_telemetry(ctx, telemetry);
            snprintf(ctx->message, sizeof(ctx->message), "T1001.003 target %s:%d unreachable", safe_host, port);
            return RICO_PROBE_ERR_FAILED;
        }
    }

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "SERVICE_PROTOCOL_TABLE_WRITABLE";
    } else if (tls_server_hello) {
        verdict = "TLS_SERVER_HELLO_NEGOTIATED";
    } else if (live_attempted && live_reachable) {
        verdict = "NON_TLS_PLAINTEXT_PROTOCOL_RESPONSE";
    } else {
        verdict = openssl_min_tls ? "OPENSSL_MIN_TLS_POLICY_ENFORCED" : "PROTOCOL_TABLES_BOUNDARY_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1001.003\",\"openssl_min_tls_configured\":%s,"
             "\"live_probe_attempted\":%s,\"target_reachable\":%s,\"tls_server_hello\":%s,\"resp_bytes\":%zu,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             openssl_min_tls ? "true" : "false",
             live_attempted ? "true" : "false", live_reachable ? "true" : "false",
             tls_server_hello ? "true" : "false", resp_bytes,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1001.003 Protocol impersonation & TLS audit: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1001_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "protocol_impersonation_audit", "t1001-003-proto-impersonation", ctx->telemetry_json);
}

static int probe_t1001_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1001_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1001_003 = {
    .plugin_id           = "plugin-mitre-t1001-003-protocol-impersonation",
    .name                = "Protocol Impersonation TLS/HTTP Framing Audit Probe",
    .technique_id        = "T1001.003",
    .tactic              = "c2",
    .description         = "Atomic probe auditing /etc/ssl/openssl.cnf MinProtocol policy, /etc/services and /etc/protocols DAC boundaries, and live RFC 5246 TLS 1.2 ClientHello wire negotiation",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1001_003_pre_check,
    .execute             = probe_t1001_003_execute,
    .gather_evidence     = probe_t1001_003_gather_evidence,
    .cleanup             = probe_t1001_003_cleanup,
    .verify_zero_residue = probe_t1001_003_verify_zero_residue,
};
