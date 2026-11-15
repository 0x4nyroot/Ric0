/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1552.002 - Unsecured Credentials: Credentials in Registry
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

#include "rico_probe.h"

static int probe_t1552_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1552_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char auto_logon[32] = {0}, default_pwd[128] = {0}, snmp_comm[128] = {0};
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
        "AutoAdminLogon", auto_logon, sizeof(auto_logon));
    bool has_default_pwd = (rico_probe_read_reg_str(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
        "DefaultPassword", default_pwd, sizeof(default_pwd)) == 0 && default_pwd[0] != '\0');
    bool has_snmp_comm = (rico_probe_read_reg_str(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\SNMP\\Parameters\\ValidCommunities",
        "public", snmp_comm, sizeof(snmp_comm)) == 0);
    /* Zero plaintext secrets immediately; record presence boolean only */
    rico_probe_secure_zero(default_pwd, sizeof(default_pwd));
    rico_probe_secure_zero(snmp_comm, sizeof(snmp_comm));

    uint32_t hklm_elevated = 0, hkcu_elevated = 0;
    bool has_hklm_el = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
        "AlwaysInstallElevated", &hklm_elevated) == 0);
    bool has_hkcu_el = (rico_probe_read_reg_dword(
        RICO_REG_HKCU, "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
        "AlwaysInstallElevated", &hkcu_elevated) == 0);

    bool putty_sessions = (rico_probe_audit_reg_write(
        RICO_REG_HKCU, "Software\\SimonTatham\\PuTTY\\Sessions") != RICO_PATH_MISSING);

    const char *verdict;
    if (has_default_pwd || (auto_logon[0] == '1')) {
        verdict = "WINLOGON_AUTOLOGON_PASSWORD_IN_REGISTRY";
    } else if (has_snmp_comm) {
        verdict = "SNMP_PUBLIC_COMMUNITY_IN_REGISTRY";
    } else if ((has_hklm_el && hklm_elevated == 1U) || (has_hkcu_el && hkcu_elevated == 1U)) {
        verdict = "ALWAYS_INSTALL_ELEVATED_POLICY_SET";
    } else {
        verdict = "NO_PLAINTEXT_CREDENTIALS_IN_AUDITED_REG_KEYS";
    }

    char safe_auto[32];
    rico_probe_sanitize_json_ascii(auto_logon, safe_auto, sizeof(safe_auto));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1552.002\","
             "\"auto_admin_logon\":\"%s\",\"default_password_present\":%s,"
             "\"snmp_public_community_present\":%s,\"putty_sessions_key_present\":%s,"
             "\"always_install_elevated\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_auto, has_default_pwd ? "true" : "false",
             has_snmp_comm ? "true" : "false", putty_sessions ? "true" : "false",
             (unsigned)((hklm_elevated == 1U || hkcu_elevated == 1U) ? 1U : 0U), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1552.002 Registry credentials audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1552.002 Credentials in Windows Registry probe requires a Windows host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1552_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "credentials_in_registry_audit", "t1552-002-registry-creds", ctx->telemetry_json);
}

static int probe_t1552_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1552_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1552_002 = {
    .plugin_id           = "plugin-mitre-t1552-002-credentials-in-registry",
    .name                = "Unsecured Credentials: Credentials in Registry",
    .technique_id        = "T1552.002",
    .tactic              = "credential_access",
    .description         = "Windows-only atomic probe auditing Winlogon AutoAdminLogon/DefaultPassword, SNMP communities, PuTTY sessions, and Installer registry keys without logging secret values",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1552_002_pre_check,
    .execute             = probe_t1552_002_execute,
    .gather_evidence     = probe_t1552_002_gather_evidence,
    .cleanup             = probe_t1552_002_cleanup,
    .verify_zero_residue = probe_t1552_002_verify_zero_residue,
};
