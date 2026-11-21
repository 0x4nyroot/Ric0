/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1558.003 - Kerberos SPN Encryption Downgrade and Keytab Protection Audit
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
#include <stdbool.h>
#include <stdint.h>

#if !defined(_WIN32)
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#endif

#include "rico_probe.h"

static int probe_t1558_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static void probe_t1558_003_query_kdc_rc4(
    const rico_probe_ctx_t *ctx,
    bool *kdc_probed_out,
    bool *kdc_reachable_out,
    bool *kdc_rc4_rejected_out,
    int *kdc_err_code_out)
{
    *kdc_probed_out = false;
    *kdc_reachable_out = false;
    *kdc_rc4_rejected_out = false;
    *kdc_err_code_out = 0;

    if (!ctx || !ctx->params_json) return;
    char target_host[256] = {0};
    int kdc_port = 88;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, target_host, sizeof(target_host), &kdc_port, &port_explicit, 88);

    if (!port_explicit && strstr(ctx->params_json, "\"kdc_port\"") == NULL &&
        strstr(ctx->params_json, "\"forest_domain\"") == NULL) {
        return;
    }
    int64_t custom_kdc = rico_probe_param_get_int(ctx->params_json, "kdc_port", 0);
    if (custom_kdc > 0 && custom_kdc <= 65535) {
        kdc_port = (int)custom_kdc;
    }

    *kdc_probed_out = true;
    /* RFC 4120 TCP length-prefixed ASN.1 DER KRB_AS_REQ (tag 0x6A) probing etype=23 (rc4-hmac) for SPN */
    static const uint8_t krb_as_req_rc4[] = {
        0x00, 0x00, 0x00, 0x3A, /* 4-byte TCP record length = 58 */
        0x6A, 0x38, 0x30, 0x36,
        0xA1, 0x03, 0x02, 0x01, 0x05, /* pvno = 5 */
        0xA2, 0x03, 0x02, 0x01, 0x0A, /* msg-type = KRB_AS_REQ (10) */
        0xA4, 0x2A, 0x30, 0x28,
        0xA0, 0x07, 0x03, 0x05, 0x00, 0x40, 0x81, 0x00, 0x10, /* kdc-options */
        0xA2, 0x0E, 0x1B, 0x0C, 'R','R','I','C','0','0','.','L','O','C','A','L',
        0xA3, 0x06, 0x1B, 0x04, 'T','1','5','5',
        0xA8, 0x05, 0x30, 0x03, 0x02, 0x01, 0x17  /* etype = 23 (rc4-hmac downgrade probe) */
    };
    char rx_buf[256] = {0};
    size_t rx_len = 0;
    (void)rico_probe_tcp_exchange(
        target_host, kdc_port, 1200,
        krb_as_req_rc4, sizeof(krb_as_req_rc4),
        kdc_reachable_out, rx_buf, sizeof(rx_buf), &rx_len);

    if (*kdc_reachable_out && rx_len >= 8) {
        const uint8_t *u = (const uint8_t *)rx_buf;
        /* Check for KRB_ERROR (0x7E) after 4-byte TCP length header; error-code 14 = KDC_ERR_ETYPE_NOSUPP */
        if (u[4] == 0x7E) {
            *kdc_err_code_out = (int)u[rx_len - 1];
            if (*kdc_err_code_out == 14) {
                *kdc_rc4_rejected_out = true;
            }
        }
    }
}

static int probe_t1558_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool kdc_probed = false, kdc_reachable = false, kdc_rc4_rejected = false;
    int kdc_err_code = 0;
    probe_t1558_003_query_kdc_rc4(ctx, &kdc_probed, &kdc_reachable, &kdc_rc4_rejected, &kdc_err_code);

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    uint32_t supp_etypes = 0;
    uint32_t def_etype = 0;
    bool has_supp = (rico_probe_read_reg_dword(
        RICO_REG_HKLM,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Kerberos\\Parameters",
        "SupportedEncryptionTypes",
        &supp_etypes) == 0);
    bool has_def = (rico_probe_read_reg_dword(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Lsa\\Kerberos\\Parameters",
        "DefaultEncryptionType",
        &def_etype) == 0);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Lsa\\Kerberos\\Parameters");

    /* Bit 0x4 in SupportedEncryptionTypes or etype 23 (0x17) indicates RC4-HMAC enabled */
    bool rc4_enabled = (!has_supp) || ((supp_etypes & 0x4U) != 0) || (has_def && def_etype == 23U);
    if (kdc_probed && kdc_reachable) {
        rc4_enabled = !kdc_rc4_rejected;
    }
    bool reg_protected = (reg_st == RICO_PATH_WRITE_BLOCKED || reg_st == RICO_PATH_MISSING);
    const char *verdict = (reg_protected && !rc4_enabled) ? "KERBEROS_AES_ONLY_HARDENED" : "KERBEROS_KEYTAB_OR_RC4_RISK";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1558.003\","
             "\"keytab_unprivileged_blocked\":%s,\"weak_rc4_enabled\":%s,"
             "\"supported_encryption_types\":%u,\"kdc_probed\":%s,\"kdc_reachable\":%s,\"kdc_error_code\":%d,"
             "\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             reg_protected ? "true" : "false", rc4_enabled ? "true" : "false",
             (unsigned int)supp_etypes,
             kdc_probed ? "true" : "false", kdc_reachable ? "true" : "false", kdc_err_code,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1558.003 Windows Kerberos SPN encryption policy evaluated: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool keytab_protected = (access("/etc/krb5.keytab", R_OK) != 0);
    bool rc4_configured = false;
    int fd = open("/etc/krb5.conf", O_RDONLY);
    if (fd >= 0) {
        char buf[1024] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0 && strstr(buf, "arcfour-hmac") != NULL) {
            rc4_configured = true;
        }
    }
    if (kdc_probed && kdc_reachable) {
        rc4_configured = !kdc_rc4_rejected;
    }
    const char *verdict = (keytab_protected && !rc4_configured) ? "KERBEROS_AES_ONLY_HARDENED" : "KERBEROS_KEYTAB_OR_RC4_RISK";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1558.003\",\"keytab_unprivileged_blocked\":%s,\"weak_rc4_enabled\":%s,"
             "\"kdc_probed\":%s,\"kdc_reachable\":%s,\"kdc_rc4_rejected\":%s,\"kdc_error_code\":%d,"
             "\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             keytab_protected ? "true" : "false", rc4_configured ? "true" : "false",
             kdc_probed ? "true" : "false", kdc_reachable ? "true" : "false",
             kdc_rc4_rejected ? "true" : "false", kdc_err_code,
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Kerberos SPN encryption and keytab policy evaluated: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1558_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "kerberos_spn_policy_audit", "krb5-keytab-rc4-audit", ctx->telemetry_json);
}

static int probe_t1558_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1558_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1558_003 = {
    .plugin_id           = "plugin-mitre-t1558-003-kerberoast-canary",
    .name                = "Kerberos SPN Encryption Downgrade and Keytab Protection Audit",
    .technique_id        = "T1558.003",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Kerberos SPN encryption policy (RC4-HMAC vs AES256), keytab/LSA registry restrictions, and KDC etype downgrade resistance",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1558_003_pre_check,
    .execute             = probe_t1558_003_execute,
    .gather_evidence     = probe_t1558_003_gather_evidence,
    .cleanup             = probe_t1558_003_cleanup,
    .verify_zero_residue = probe_t1558_003_verify_zero_residue,
};
