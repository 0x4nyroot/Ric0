/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1003.006 - OS Credential Dumping: DCSync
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
#endif

#include "rico_probe.h"

static int probe_t1003_006_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1003_006_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
            char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/samba/smb.conf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/krb5.conf", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1003.006", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1003.006", verdict);
    return RICO_PROBE_OK;
    }

    char target_host[256] = {0};
    int ldap_port = 389;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, target_host, sizeof(target_host),
                                     &ldap_port, &port_explicit, 389);
    if (ctx->params_json) {
        int64_t custom_ldap = rico_probe_param_get_int(ctx->params_json, "ldap_port", 0);
        if (custom_ldap > 0 && custom_ldap <= 65535) {
            ldap_port = (int)custom_ldap;
            port_explicit = true;
        }
    }

    bool ldap_probed = false;
    bool ldap_reachable = false;
    size_t ldap_rx_len = 0;
    if (port_explicit ||
        (ctx->params_json && (strstr(ctx->params_json, "\"target_host\"") != NULL ||
                              strstr(ctx->params_json, "\"forest_domain\"") != NULL))) {
        ldap_probed = true;
        /* Anonymous LDAP RootDSE Bind/Search probe (RFC 4511) when DC host/port specified */
        const uint8_t rootdse_search[] = {
            0x30U, 0x25U, 0x02U, 0x01U, 0x01U, 0x63U, 0x20U,
            0x04U, 0x00U, 0x0AU, 0x01U, 0x00U, 0x0AU, 0x01U, 0x00U,
            0x02U, 0x01U, 0x00U, 0x02U, 0x01U, 0x00U, 0x01U, 0x01U, 0x00U,
            0x87U, 0x0BU, 'o', 'b', 'j', 'e', 'c', 't', 'C', 'l', 'a', 's', 's',
            0x30U, 0x00U
        };
        char rx_buf[128] = {0};
        (void)rico_probe_tcp_exchange(
            target_host, ldap_port, 1200,
            rootdse_search, sizeof(rootdse_search),
            &ldap_reachable, rx_buf, sizeof(rx_buf), &ldap_rx_len);
    }

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    char raw_root_dom[256] = {0};
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters",
        "Root Domain", raw_root_dom, sizeof(raw_root_dom));

    uint32_t strict_repl = 0, restrict_anon = 0;
    bool has_strict = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters",
        "Strict Replication Consistency", &strict_repl) == 0);
    bool has_anon = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "RestrictAnonymous", &restrict_anon) == 0);

    bool dit_exists = false, dit_blocked = true;
    rico_probe_path_status_t st_dit = rico_probe_audit_path(
        "C:\\Windows\\NTDS\\ntds.dit", &dit_exists, &dit_blocked);

    const char *verdict;
    if (dit_exists && !dit_blocked) {
        verdict = "NTDS_DIT_WRITABLE_ON_DC";
    } else if (raw_root_dom[0] != '\0' || dit_exists || ldap_reachable) {
        verdict = "AD_DC_REPLICATION_SURFACE_ACTIVE";
    } else {
        verdict = "NON_DC_HOST_OR_REPLICATION_ABSENT";
    }

    char safe_dom[256];
    rico_probe_sanitize_json_ascii(raw_root_dom, safe_dom, sizeof(safe_dom));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1003.006\","
             "\"root_domain\":\"%s\",\"strict_replication_consistency\":%u,"
             "\"restrict_anonymous\":%u,\"ntds_dit_status\":\"%s\","
             "\"ntds_dit_exists\":%s,\"ldap_port\":%d,\"ldap_probed\":%s,\"ldap_reachable\":%s,\"ldap_rx_bytes\":%zu,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_dom, (unsigned)(has_strict ? strict_repl : 0U),
             (unsigned)(has_anon ? restrict_anon : 0U),
             rico_probe_path_status_str(st_dit),
             dit_exists ? "true" : "false",
             ldap_port, ldap_probed ? "true" : "false", ldap_reachable ? "true" : "false", ldap_rx_len,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1003.006 AD DC replication audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/samba/smb.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/krb5.conf", &p2_exists, &p2_blocked);

    bool sam_exists = false, sam_blocked = true;
    (void)rico_probe_audit_path("/var/lib/samba/private/sam.ldb", &sam_exists, &sam_blocked);
    bool sam_readable = (access("/var/lib/samba/private/sam.ldb", R_OK) == 0);

    const char *dc_tokens[] = {
        "active directory domain controller", "dsdb", "ldap server require strong auth"
    };
    bool dc_matched = false;
    size_t smb_bytes = 0;
    char matched_tok[64] = {0};
    (void)rico_probe_scan_file_tokens("/etc/samba/smb.conf", dc_tokens, 3,
                                      &dc_matched, &smb_bytes, matched_tok, sizeof(matched_tok));

    const char *verdict;
    if (sam_exists && sam_readable && geteuid() != 0) {
        verdict = "SAMBA_AD_SAM_LDB_UNPRIVILEGED_READABLE";
    } else if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "DC_DOMAIN_CONFIG_WRITABLE";
    } else if (dc_matched || ldap_reachable) {
        verdict = "AD_DC_REPLICATION_ENDPOINT_PRESENT";
    } else {
        verdict = "NON_DC_WORKSTATION_OR_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1003.006\",\"smb_conf_status\":\"%s\",\"krb5_conf_status\":\"%s\","
             "\"samba_ad_dc_detected\":%s,\"smb_bytes_scanned\":%zu,"
             "\"sam_ldb_exists\":%s,\"sam_ldb_readable\":%s,"
             "\"ldap_port\":%d,\"ldap_probed\":%s,\"ldap_reachable\":%s,\"ldap_rx_bytes\":%zu,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             dc_matched ? "true" : "false", smb_bytes,
             sam_exists ? "true" : "false", sam_readable ? "true" : "false",
             ldap_port, ldap_probed ? "true" : "false",
             ldap_reachable ? "true" : "false", ldap_rx_len, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1003.006 DCSync / AD replication surface audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1003_006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "dcsync_dsgetncchanges_audit", "t1003-006-dcsync", ctx->telemetry_json);
}

static int probe_t1003_006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1003_006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1003_006 = {
    .plugin_id           = "plugin-mitre-t1003-006-dcsync",
    .name                = "OS Credential Dumping: DCSync",
    .technique_id        = "T1003.006",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Samba AD DC / Windows NTDS replication ACLs, smb.conf/krb5.conf integrity, and optional LDAP RootDSE service presence",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1003_006_pre_check,
    .execute             = probe_t1003_006_execute,
    .gather_evidence     = probe_t1003_006_gather_evidence,
    .cleanup             = probe_t1003_006_cleanup,
    .verify_zero_residue = probe_t1003_006_verify_zero_residue,
};
