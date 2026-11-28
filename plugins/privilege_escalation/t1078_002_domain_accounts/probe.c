/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1078.002 - Valid Accounts Domain Authentication Config Audit Probe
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
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1078_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1078_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t req_sign_seal = 0;
    (void)rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters",
        "RequireSignOrSeal", &req_sign_seal);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\Netlogon");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1078.002\","
             "\"require_sign_or_seal\":%u,\"netlogon_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)req_sign_seal, rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1078.002 Windows Netlogon domain account audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/krb5.conf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/sssd/sssd.conf", &p2_exists, &p2_blocked);

    static const char *const k_krb_toks[] = { "default_realm", "allow_weak_crypto" };
    bool krb_tok = false;
    char matched_krb[48] = {0};
    (void)rico_probe_scan_file_tokens("/etc/krb5.conf", k_krb_toks, 2, &krb_tok, NULL, matched_krb, sizeof(matched_krb));

    static const char *const k_sssd_toks[] = { "cache_credentials = true", "enumerate = true" };
    bool sssd_tok = false;
    (void)rico_probe_scan_file_tokens("/etc/sssd/sssd.conf", k_sssd_toks, 2, &sssd_tok, NULL, NULL, 0);

    static const char *const k_dom_bins[] = { "kinit", "wbinfo", "realm" };
    char bin_found[128] = {0};
    bool has_dom_cli = (rico_probe_check_bin_in_path(k_dom_bins, 3, bin_found, sizeof(bin_found)) == RICO_PROBE_OK);

    bool sssd_readable = (access("/etc/sssd/sssd.conf", R_OK) == 0);
    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || sssd_readable)
        ? "DOMAIN_AUTH_CONFIG_EXPOSURE"
        : "DOMAIN_ACCOUNT_CONFIG_BOUNDARIES_HARDENED";

    char safe_krb[48] = {0}, safe_bin[128] = {0};
    rico_probe_sanitize_json_ascii(matched_krb, safe_krb, sizeof(safe_krb));
    rico_probe_sanitize_json_ascii(bin_found, safe_bin, sizeof(safe_bin));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1078.002\",\"krb5_token\":\"%s\",\"sssd_cached_or_enum\":%s,"
             "\"sssd_conf_readable\":%s,\"domain_cli_present\":%s,\"domain_cli\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_krb, sssd_tok ? "true" : "false", sssd_readable ? "true" : "false",
             has_dom_cli ? "true" : "false", safe_bin,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1078.002 Kerberos/SSSD domain account audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1078_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "domain_accounts_config_audit", "t1078-002-domacct-audit", ctx->telemetry_json);
}

static int probe_t1078_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1078_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1078_002 = {
    .plugin_id           = "plugin-mitre-t1078-002-domain-accounts",
    .name                = "Valid Accounts Domain Authentication Config Audit Probe",
    .technique_id        = "T1078.002",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing Kerberos (/etc/krb5.conf) and SSSD (/etc/sssd/sssd.conf) domain account configuration permissions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1078_002_pre_check,
    .execute             = probe_t1078_002_execute,
    .gather_evidence     = probe_t1078_002_gather_evidence,
    .cleanup             = probe_t1078_002_cleanup,
    .verify_zero_residue = probe_t1078_002_verify_zero_residue,
};
