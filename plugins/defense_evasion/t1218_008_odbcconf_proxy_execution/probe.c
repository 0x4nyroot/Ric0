/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1218.008 - System Binary Proxy Execution: Odbcconf Proxy Execution Probe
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

static int probe_t1218_008_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1218_008_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *sysroot = getenv("SystemRoot");
    if (!sysroot || !sysroot[0]) sysroot = "C:\\Windows";

    char odbc64[512], odbc32[512];
    snprintf(odbc64, sizeof(odbc64), "%.460s\\System32\\odbcconf.exe", sysroot);
    snprintf(odbc32, sizeof(odbc32), "%.460s\\SysWOW64\\odbcconf.exe", sysroot);

    bool ex64 = false, blk64 = true;
    rico_probe_path_status_t st64 = rico_probe_audit_path(odbc64, &ex64, &blk64);
    bool ex32 = false, blk32 = true;
    rico_probe_path_status_t st32 = rico_probe_audit_path(odbc32, &ex32, &blk32);

    rico_probe_path_status_t hklm_odbc = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\ODBC\\ODBCINST.INI");
    rico_probe_path_status_t hkcu_odbc = rico_probe_audit_reg_write(
        RICO_REG_HKCU, "SOFTWARE\\ODBC\\ODBCINST.INI");

    uint32_t applocker_exe = 0;
    bool has_applocker = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\SrpV2\\Exe",
        "EnforcementMode", &applocker_exe) == 0);

    const char *verdict;
    if ((ex64 && !blk64) || (ex32 && !blk32)) {
        verdict = "ODBCCONF_BINARY_WRITABLE";
    } else if (hklm_odbc == RICO_PATH_WRITABLE) {
        verdict = "HKLM_ODBCINST_REG_WRITABLE";
    } else if (has_applocker && applocker_exe == 1) {
        verdict = "ODBCCONF_APPLOCKER_BLOCKED";
    } else if (ex64 || ex32) {
        verdict = "ODBCCONF_PROXY_AVAILABLE";
    } else {
        verdict = "ODBCCONF_BINARY_NOT_FOUND";
    }

    char safe64[512];
    rico_probe_sanitize_json_ascii(odbc64, safe64, sizeof(safe64));

    char telemetry[1408];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1218.008\","
             "\"odbcconf_sys32\":\"%s\",\"sys32_status\":\"%s\",\"sys32_exists\":%s,"
             "\"syswow64_status\":\"%s\",\"syswow64_exists\":%s,"
             "\"hklm_odbcinst_reg_status\":\"%s\",\"hkcu_odbcinst_reg_status\":\"%s\","
             "\"applocker_exe_enforcement\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe64, rico_probe_path_status_str(st64), ex64 ? "true" : "false",
             rico_probe_path_status_str(st32), ex32 ? "true" : "false",
             rico_probe_path_status_str(hklm_odbc), rico_probe_path_status_str(hkcu_odbc),
             (unsigned)(has_applocker ? applocker_exe : 0U), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1218.008 odbcconf proxy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1218.008 odbcconf proxy execution probe requires a Windows host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1218_008_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "odbcconf_proxy_execution_audit", "t1218-008-odbcconf-proxy", ctx->telemetry_json);
}

static int probe_t1218_008_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1218_008_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1218_008 = {
    .plugin_id           = "plugin-mitre-t1218-008-odbcconf-proxy",
    .name                = "System Binary Proxy Execution: Odbcconf Proxy Execution Probe",
    .technique_id        = "T1218.008",
    .tactic              = "defense_evasion",
    .description         = "Windows-only atomic probe auditing odbcconf.exe presence, ODBCINST.INI registry write ACLs, and AppLocker execution controls",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1218_008_pre_check,
    .execute             = probe_t1218_008_execute,
    .gather_evidence     = probe_t1218_008_gather_evidence,
    .cleanup             = probe_t1218_008_cleanup,
    .verify_zero_residue = probe_t1218_008_verify_zero_residue,
};
