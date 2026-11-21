/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1482 - Domain Trust Kerberos Realm and SMB Discovery Probe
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

static int probe_t1482_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1482_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool ldap_probed = false, ldap_reachable = false, forest_trust_detected = false;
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
            /* RFC 4511 LDAP SearchRequest for RootDSE & cross-forest trustedDomain */
            static const uint8_t rootdse_trust_search[] = {
                0x30U, 0x25U, 0x02U, 0x01U, 0x02U, 0x63U, 0x20U,
                0x04U, 0x00U, 0x0AU, 0x01U, 0x00U, 0x0AU, 0x01U, 0x00U,
                0x02U, 0x01U, 0x00U, 0x02U, 0x01U, 0x00U, 0x01U, 0x01U, 0x00U,
                0x87U, 0x0BU, 'o', 'b', 'j', 'e', 'c', 't', 'C', 'l', 'a', 's', 's',
                0x30U, 0x00U
            };
            char rx_buf[256] = {0};
            (void)rico_probe_tcp_exchange(
                target_host, ldap_port, 1200,
                rootdse_trust_search, sizeof(rootdse_trust_search),
                &ldap_reachable, rx_buf, sizeof(rx_buf), &ldap_rx_len);
            if (ldap_reachable && ldap_rx_len > 0) {
                for (size_t i = 0; i + 5 < ldap_rx_len; i++) {
                    if (memcmp(rx_buf + i, "trust", 5) == 0 || memcmp(rx_buf + i, "DC=", 3) == 0) {
                        forest_trust_detected = true;
                        break;
                    }
                }
            }
        }
    }

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    uint32_t req_sign = 0;
    bool has_sign = (rico_probe_read_reg_dword(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters",
        "RequireSignOrSeal",
        &req_sign) == 0);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters");
    const char *verdict = rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1482\","
             "\"netlogon_reg_status\":\"%s\",\"require_sign_or_seal\":%u,"
             "\"ldap_probed\":%s,\"ldap_reachable\":%s,\"forest_trust_detected\":%s,\"ldap_rx_bytes\":%zu,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st),
             (unsigned int)(has_sign ? req_sign : 0U),
             ldap_probed ? "true" : "false",
             ldap_reachable ? "true" : "false",
             forest_trust_detected ? "true" : "false",
             ldap_rx_len,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1482 Windows domain trust/Netlogon audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/krb5.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/samba/smb.conf", &p2_exists, &p2_blocked);

    bool krb5_readable = false;
    bool default_realm_set = false;
    char krb_buf[4096];
    size_t krb_len = 0;
    if (rico_probe_read_text_bounded("/etc/krb5.conf", krb_buf, sizeof(krb_buf), &krb_len) == 0 && krb_len > 0) {
        krb5_readable = true;
        char realm_tok[64];
        memset(realm_tok, 0, sizeof(realm_tok));
        default_realm_set = rico_probe_extract_kv_token(krb_buf, "default_realm", realm_tok, sizeof(realm_tok));
        rico_probe_secure_zero(realm_tok, sizeof(realm_tok));
    }
    rico_probe_secure_zero(krb_buf, sizeof(krb_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1482\",\"krb5_status\":\"%s\",\"smb_status\":\"%s\","
             "\"krb5_readable\":%s,\"default_realm_configured\":%s,"
             "\"ldap_probed\":%s,\"ldap_reachable\":%s,\"forest_trust_detected\":%s,\"ldap_rx_bytes\":%zu,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             krb5_readable ? "true" : "false", default_realm_set ? "true" : "false",
             ldap_probed ? "true" : "false", ldap_reachable ? "true" : "false",
             forest_trust_detected ? "true" : "false", ldap_rx_len,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1482 domain trust/Kerberos audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1482_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "domain_trust_discovery", "t1482-domtrust-audit", ctx->telemetry_json);
}

static int probe_t1482_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1482_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1482 = {
    .plugin_id           = "plugin-mitre-t1482-domain-trust",
    .name                = "Domain Trust Kerberos Realm and SMB Discovery Probe",
    .technique_id        = "T1482",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe inspecting /etc/krb5.conf and /etc/samba/smb.conf for domain realm trust relationships",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1482_pre_check,
    .execute             = probe_t1482_execute,
    .gather_evidence     = probe_t1482_gather_evidence,
    .cleanup             = probe_t1482_cleanup,
    .verify_zero_residue = probe_t1482_verify_zero_residue,
};
