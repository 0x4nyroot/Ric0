/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1218.012 - System Binary Proxy Execution: Verclsid Proxy Execution Probe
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

static int probe_t1218_012_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1218_012_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *sysroot = getenv("SystemRoot");
    if (!sysroot || !sysroot[0]) sysroot = "C:\\Windows";

    char verclsid[512];
    snprintf(verclsid, sizeof(verclsid), "%.460s\\System32\\verclsid.exe", sysroot);

    bool bin_exists = false, bin_blocked = true;
    rico_probe_path_status_t bin_st = rico_probe_audit_path(verclsid, &bin_exists, &bin_blocked);

    rico_probe_path_status_t hkcu_clsid = rico_probe_audit_reg_write(
        RICO_REG_HKCU, "Software\\Classes\\CLSID");
    rico_probe_path_status_t hklm_shellext = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved");

    uint32_t enforce_ext = 0, applocker_exe = 0;
    bool has_enforce_ext = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer",
        "EnforceShellExtensionSecurity", &enforce_ext) == 0);
    bool has_applocker = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\SrpV2\\Exe",
        "EnforcementMode", &applocker_exe) == 0);

    const char *verdict;
    if (bin_exists && !bin_blocked) {
        verdict = "VERCLSID_BINARY_WRITABLE";
    } else if (hklm_shellext == RICO_PATH_WRITABLE) {
        verdict = "SHELL_EXTENSIONS_APPROVED_WRITABLE";
    } else if (has_applocker && applocker_exe == 1) {
        verdict = "VERCLSID_APPLOCKER_ENFORCED";
    } else if (hkcu_clsid == RICO_PATH_WRITABLE) {
        verdict = "HKCU_CLSID_PROXY_SURFACE_OPEN";
    } else {
        verdict = "VERCLSID_BOUNDARIES_HARDENED";
    }

    char safe_path[512];
    rico_probe_sanitize_json_ascii(verclsid, safe_path, sizeof(safe_path));

    char telemetry[1408];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1218.012\","
             "\"verclsid_path\":\"%s\",\"verclsid_status\":\"%s\",\"verclsid_exists\":%s,"
             "\"hkcu_clsid_reg_status\":\"%s\",\"hklm_shell_ext_reg_status\":\"%s\","
             "\"enforce_shell_ext_security\":%u,\"applocker_exe_enforcement\":%u,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_path, rico_probe_path_status_str(bin_st), bin_exists ? "true" : "false",
             rico_probe_path_status_str(hkcu_clsid), rico_probe_path_status_str(hklm_shellext),
             (unsigned)(has_enforce_ext ? enforce_ext : 0U),
             (unsigned)(has_applocker ? applocker_exe : 0U), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1218.012 verclsid proxy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1218.012 verclsid COM proxy probe requires a Windows host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1218_012_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "verclsid_proxy_execution_audit", "t1218-012-verclsid-proxy", ctx->telemetry_json);
}

static int probe_t1218_012_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1218_012_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1218_012 = {
    .plugin_id           = "plugin-mitre-t1218-012-verclsid-proxy",
    .name                = "System Binary Proxy Execution: Verclsid Proxy Execution Probe",
    .technique_id        = "T1218.012",
    .tactic              = "defense_evasion",
    .description         = "Windows-only atomic probe auditing verclsid.exe binary permissions, HKCU CLSID/Shell Extension registry ACLs, and AppLocker controls",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1218_012_pre_check,
    .execute             = probe_t1218_012_execute,
    .gather_evidence     = probe_t1218_012_gather_evidence,
    .cleanup             = probe_t1218_012_cleanup,
    .verify_zero_residue = probe_t1218_012_verify_zero_residue,
};
