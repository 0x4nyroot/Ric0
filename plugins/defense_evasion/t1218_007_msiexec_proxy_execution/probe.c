/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1218.007 - System Binary Proxy Execution: Msiexec Proxy Execution Probe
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

static int probe_t1218_007_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1218_007_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *sysroot = getenv("SystemRoot");
    if (!sysroot || !sysroot[0]) sysroot = "C:\\Windows";

    char msiexec_path[512];
    snprintf(msiexec_path, sizeof(msiexec_path), "%.460s\\System32\\msiexec.exe", sysroot);

    bool msi_exists = false, msi_blocked = true;
    rico_probe_path_status_t msi_st = rico_probe_audit_path(msiexec_path, &msi_exists, &msi_blocked);

    uint32_t disable_msi = 0, hklm_elevated = 0, hkcu_elevated = 0;
    uint32_t applocker_exe = 0, safer_default = 0;
    bool has_disable_msi = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
        "DisableMSI", &disable_msi) == 0);
    bool has_hklm_elevated = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
        "AlwaysInstallElevated", &hklm_elevated) == 0);
    bool has_hkcu_elevated = (rico_probe_read_reg_dword(
        RICO_REG_HKCU, "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
        "AlwaysInstallElevated", &hkcu_elevated) == 0);
    bool has_applocker = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\SrpV2\\Exe",
        "EnforcementMode", &applocker_exe) == 0);
    bool has_safer = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers",
        "DefaultLevel", &safer_default) == 0);

    const char *verdict;
    if ((has_hklm_elevated && hklm_elevated == 1) || (has_hkcu_elevated && hkcu_elevated == 1)) {
        verdict = "ALWAYS_INSTALL_ELEVATED_EXPOSED";
    } else if (msi_exists && !msi_blocked) {
        verdict = "MSIEXEC_BINARY_WRITABLE";
    } else if ((has_disable_msi && disable_msi >= 1) ||
               (has_applocker && applocker_exe == 1) ||
               (has_safer && safer_default == 0)) {
        verdict = "MSIEXEC_POLICY_RESTRICTED";
    } else if (msi_exists) {
        verdict = "MSIEXEC_DEFAULT_EXECUTION_PERMITTED";
    } else {
        verdict = "MSIEXEC_BINARY_NOT_FOUND";
    }

    char safe_path[512];
    rico_probe_sanitize_json_ascii(msiexec_path, safe_path, sizeof(safe_path));

    char telemetry[1408];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1218.007\","
             "\"msiexec_path\":\"%s\",\"msiexec_status\":\"%s\",\"msiexec_exists\":%s,"
             "\"disable_msi_set\":%s,\"disable_msi\":%u,"
             "\"hklm_always_install_elevated\":%u,\"hkcu_always_install_elevated\":%u,"
             "\"applocker_exe_enforcement\":%u,\"safer_default_level\":%u,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_path, rico_probe_path_status_str(msi_st), msi_exists ? "true" : "false",
             has_disable_msi ? "true" : "false", (unsigned)disable_msi,
             (unsigned)(has_hklm_elevated ? hklm_elevated : 0U),
             (unsigned)(has_hkcu_elevated ? hkcu_elevated : 0U),
             (unsigned)(has_applocker ? applocker_exe : 0U),
             (unsigned)(has_safer ? safer_default : 0U),
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1218.007 msiexec proxy policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1218.007 msiexec proxy execution probe requires a Windows host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1218_007_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "msiexec_proxy_execution_audit", "t1218-007-msiexec-proxy", ctx->telemetry_json);
}

static int probe_t1218_007_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1218_007_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1218_007 = {
    .plugin_id           = "plugin-mitre-t1218-007-msiexec-proxy",
    .name                = "System Binary Proxy Execution: Msiexec Proxy Execution Probe",
    .technique_id        = "T1218.007",
    .tactic              = "defense_evasion",
    .description         = "Windows-only atomic probe auditing msiexec.exe binary permissions, DisableMSI/AlwaysInstallElevated Installer policies, and AppLocker controls",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1218_007_pre_check,
    .execute             = probe_t1218_007_execute,
    .gather_evidence     = probe_t1218_007_gather_evidence,
    .cleanup             = probe_t1218_007_cleanup,
    .verify_zero_residue = probe_t1218_007_verify_zero_residue,
};
