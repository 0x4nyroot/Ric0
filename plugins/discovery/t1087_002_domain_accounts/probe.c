/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1087.002 - Domain Account Discovery Probe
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

static int probe_t1087_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1087_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool ldap_probed = false, ldap_reachable = false;
    size_t ldap_rx_len = 0;
    if (ctx->params_json) {
        char target_host[256] = {0};
        int ldap_port = 389;
        bool port_explicit = false;
        rico_probe_resolve_target_params(ctx, target_host, sizeof(target_host), &ldap_port, &port_explicit, 389);
        int64_t custom_ldap = rico_probe_param_get_int(ctx->params_json, "ldap_port", 0);
        if (custom_ldap > 0 && custom_ldap <= 65535) {
            ldap_port = (int)custom_ldap;
            port_explicit = true;
        }
        if (port_explicit || strstr(ctx->params_json, "\"forest_domain\"") != NULL) {
            ldap_probed = true;
            static const uint8_t rootdse_acct_search[] = {
                0x30U, 0x25U, 0x02U, 0x01U, 0x03U, 0x63U, 0x20U,
                0x04U, 0x00U, 0x0AU, 0x01U, 0x00U, 0x0AU, 0x01U, 0x00U,
                0x02U, 0x01U, 0x00U, 0x02U, 0x01U, 0x00U, 0x01U, 0x01U, 0x00U,
                0x87U, 0x0BU, 'o', 'b', 'j', 'e', 'c', 't', 'C', 'l', 'a', 's', 's',
                0x30U, 0x00U
            };
            char rx_buf[256] = {0};
            (void)rico_probe_tcp_exchange(
                target_host, ldap_port, 1200,
                rootdse_acct_search, sizeof(rootdse_acct_search),
                &ldap_reachable, rx_buf, sizeof(rx_buf), &ldap_rx_len);
        }
    }

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    uint32_t restrict_anon = 0, restrict_sam = 0;
    bool has_anon = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "RestrictAnonymous", &restrict_anon) == 0);
    bool has_sam = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "RestrictAnonymousSAM", &restrict_sam) == 0);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa");

    const char *verdict = ((has_anon && restrict_anon >= 1U) || (has_sam && restrict_sam >= 1U))
        ? "DOMAIN_FEDERATION_CONFIGURED" : rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1087.002\","
             "\"restrict_anonymous\":%u,\"restrict_anonymous_sam\":%u,"
             "\"ldap_probed\":%s,\"ldap_reachable\":%s,\"ldap_rx_bytes\":%zu,"
             "\"lsa_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             (unsigned int)(has_anon ? restrict_anon : 0U),
             (unsigned int)(has_sam ? restrict_sam : 0U),
             ldap_probed ? "true" : "false", ldap_reachable ? "true" : "false", ldap_rx_len,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1087.002 Windows AD domain account policy evaluated: %s", verdict);
    return RICO_PROBE_OK;
#else
    struct stat st_krb, st_sssd;
    bool krb5_present = (stat("/etc/krb5.conf", &st_krb) == 0);
    bool sssd_present = (stat("/etc/sssd/sssd.conf", &st_sssd) == 0);
    const char *verdict = (krb5_present || sssd_present || ldap_reachable)
        ? "DOMAIN_FEDERATION_CONFIGURED" : "STANDALONE_LOCAL_IDENTITY";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1087.002\",\"krb5_conf_present\":%s,\"sssd_conf_present\":%s,"
             "\"ldap_probed\":%s,\"ldap_reachable\":%s,\"ldap_rx_bytes\":%zu,"
             "\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             krb5_present ? "true" : "false", sssd_present ? "true" : "false",
             ldap_probed ? "true" : "false", ldap_reachable ? "true" : "false", ldap_rx_len,
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Domain account configuration discovery evaluated: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1087_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "domain_accounts_telemetry", "nss-domain-audit", ctx->telemetry_json);
}

static int probe_t1087_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1087_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1087_002 = {
    .plugin_id           = "plugin-mitre-t1087-002-domain-accounts",
    .name                = "Domain Account Discovery Probe",
    .technique_id        = "T1087.002",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe inspecting NSS, SSSD, Kerberos, Windows LSA RestrictAnonymous, and LDAP RootDSE for domain account federation",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1087_002_pre_check,
    .execute             = probe_t1087_002_execute,
    .gather_evidence     = probe_t1087_002_gather_evidence,
    .cleanup             = probe_t1087_002_cleanup,
    .verify_zero_residue = probe_t1087_002_verify_zero_residue,
};
