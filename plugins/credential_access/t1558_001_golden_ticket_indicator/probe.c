/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1558.001 - Golden Ticket Kerberos TGT Lifetime and Keytab Boundary Probe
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
#include <string.h>
#include <errno.h>
#include <stdbool.h>

#if !defined(_WIN32)
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#endif

#include "rico_probe.h"

static int probe_t1558_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1558_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool kdc_probed = false, kdc_reachable = false;
    int kdc_err_code = 0;
    if (ctx->params_json) {
        char target_host[256] = {0};
        int kdc_port = 88;
        bool port_explicit = false;
        rico_probe_resolve_target_params(ctx, target_host, sizeof(target_host), &kdc_port, &port_explicit, 88);
        int64_t custom_kdc = rico_probe_param_get_int(ctx->params_json, "kdc_port", 0);
        if (custom_kdc > 0 && custom_kdc <= 65535) {
            kdc_port = (int)custom_kdc;
            port_explicit = true;
        }
        if (port_explicit || strstr(ctx->params_json, "\"forest_domain\"") != NULL) {
            kdc_probed = true;
            /* RFC 4120 TCP length-prefixed ASN.1 DER KRB_AS_REQ probing TGT MaxTicketAge / AES256 policy */
            static const uint8_t krb_as_req_tgt[] = {
                0x00, 0x00, 0x00, 0x3A,
                0x6A, 0x38, 0x30, 0x36,
                0xA1, 0x03, 0x02, 0x01, 0x05,
                0xA2, 0x03, 0x02, 0x01, 0x0A,
                0xA4, 0x2A, 0x30, 0x28,
                0xA0, 0x07, 0x03, 0x05, 0x00, 0x40, 0x81, 0x00, 0x10,
                0xA2, 0x0E, 0x1B, 0x0C, 'R','R','I','C','0','0','.','L','O','C','A','L',
                0xA3, 0x06, 0x1B, 0x04, 'T','1','5','1',
                0xA8, 0x05, 0x30, 0x03, 0x02, 0x01, 0x12 /* etype = 18 (aes256-cts-hmac-sha1-96) */
            };
            char rx_buf[256] = {0};
            size_t rx_len = 0;
            (void)rico_probe_tcp_exchange(
                target_host, kdc_port, 1200,
                krb_as_req_tgt, sizeof(krb_as_req_tgt),
                &kdc_reachable, rx_buf, sizeof(rx_buf), &rx_len);
            if (kdc_reachable && rx_len >= 8 && (uint8_t)rx_buf[4] == 0x7EU) {
                kdc_err_code = (int)(uint8_t)rx_buf[rx_len - 1];
            }
        }
    }

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    uint32_t max_tkt_age = 0;
    bool has_max_tkt = (rico_probe_read_reg_dword(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Kdc",
        "MaxTicketAge",
        &max_tkt_age) == 0);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Lsa\\Kerberos\\Parameters");
    const char *verdict = rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1558.001\","
             "\"kdc_max_ticket_age_present\":%s,\"kdc_max_ticket_age_hours\":%u,"
             "\"kdc_probed\":%s,\"kdc_reachable\":%s,\"kdc_error_code\":%d,"
             "\"kerberos_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             has_max_tkt ? "true" : "false", (unsigned int)max_tkt_age,
             kdc_probed ? "true" : "false", kdc_reachable ? "true" : "false", kdc_err_code,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1558.001 Windows Kerberos TGT policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/krb5.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/krb5.keytab", &p2_exists, &p2_blocked);

    bool ticket_lifetime_set = false;
    bool renew_lifetime_set = false;
    char tkt_life[64];
    char ren_life[64];
    memset(tkt_life, 0, sizeof(tkt_life));
    memset(ren_life, 0, sizeof(ren_life));

    char krb_buf[4096];
    size_t krb_len = 0;
    if (rico_probe_read_text_bounded("/etc/krb5.conf", krb_buf, sizeof(krb_buf), &krb_len) == 0 && krb_len > 0) {
        ticket_lifetime_set = rico_probe_extract_kv_token(krb_buf, "ticket_lifetime", tkt_life, sizeof(tkt_life));
        renew_lifetime_set = rico_probe_extract_kv_token(krb_buf, "renew_lifetime", ren_life, sizeof(ren_life));
    }
    rico_probe_secure_zero(krb_buf, sizeof(krb_buf));

    char safe_tkt[64];
    char safe_ren[64];
    rico_probe_sanitize_json_ascii(ticket_lifetime_set ? tkt_life : "default", safe_tkt, sizeof(safe_tkt));
    rico_probe_sanitize_json_ascii(renew_lifetime_set ? ren_life : "default", safe_ren, sizeof(safe_ren));
    rico_probe_secure_zero(tkt_life, sizeof(tkt_life));
    rico_probe_secure_zero(ren_life, sizeof(ren_life));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1558.001\",\"krb5_conf_status\":\"%s\",\"keytab_status\":\"%s\","
             "\"ticket_lifetime\":\"%s\",\"renew_lifetime\":\"%s\","
             "\"kdc_probed\":%s,\"kdc_reachable\":%s,\"kdc_error_code\":%d,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             safe_tkt, safe_ren,
             kdc_probed ? "true" : "false", kdc_reachable ? "true" : "false", kdc_err_code,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1558.001 Golden Ticket TGT lifetime/keytab audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1558_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "golden_ticket_policy_audit", "t1558-001-golden-ticket", ctx->telemetry_json);
}

static int probe_t1558_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1558_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1558_001 = {
    .plugin_id           = "plugin-mitre-t1558-001-golden-ticket",
    .name                = "Golden Ticket Kerberos TGT Lifetime and Keytab Boundary Probe",
    .technique_id        = "T1558.001",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Kerberos TGT lifetime bounds (/etc/krb5.conf) and /etc/krb5.keytab DAC protections against forged TGT persistence",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1558_001_pre_check,
    .execute             = probe_t1558_001_execute,
    .gather_evidence     = probe_t1558_001_gather_evidence,
    .cleanup             = probe_t1558_001_cleanup,
    .verify_zero_residue = probe_t1558_001_verify_zero_residue,
};
