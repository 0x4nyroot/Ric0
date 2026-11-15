/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1218.013 - System Binary Proxy Execution: Mavinject Proxy Execution Probe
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

static int probe_t1218_013_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1218_013_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *sysroot = getenv("SystemRoot");
    if (!sysroot || !sysroot[0]) sysroot = "C:\\Windows";

    char mav64[512], mav32[512];
    snprintf(mav64, sizeof(mav64), "%.460s\\System32\\mavinject.exe", sysroot);
    snprintf(mav32, sizeof(mav32), "%.460s\\SysWOW64\\mavinject.exe", sysroot);

    bool ex64 = false, blk64 = true;
    rico_probe_path_status_t st64 = rico_probe_audit_path(mav64, &ex64, &blk64);
    bool ex32 = false, blk32 = true;
    rico_probe_path_status_t st32 = rico_probe_audit_path(mav32, &ex32, &blk32);

    uint32_t appv_enabled = 0, applocker_exe = 0;
    bool has_appv = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\AppV\\Client\\Integration",
        "Enabled", &appv_enabled) == 0);
    bool has_applocker = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\SrpV2\\Exe",
        "EnforcementMode", &applocker_exe) == 0);

    const char *verdict;
    if ((ex64 && !blk64) || (ex32 && !blk32)) {
        verdict = "MAVINJECT_BINARY_WRITABLE";
    } else if (has_applocker && applocker_exe == 1) {
        verdict = "MAVINJECT_APPLOCKER_ENFORCED";
    } else if (ex64 || ex32) {
        verdict = "MAVINJECT_SYSTEM_BINARY_EXPOSED";
    } else {
        verdict = "MAVINJECT_NOT_DEPLOYED";
    }

    char safe64[512];
    rico_probe_sanitize_json_ascii(mav64, safe64, sizeof(safe64));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1218.013\","
             "\"mavinject_sys32\":\"%s\",\"sys32_status\":\"%s\",\"sys32_exists\":%s,"
             "\"syswow64_status\":\"%s\",\"syswow64_exists\":%s,"
             "\"appv_integration_present\":%s,\"appv_enabled\":%u,"
             "\"applocker_exe_enforcement\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe64, rico_probe_path_status_str(st64), ex64 ? "true" : "false",
             rico_probe_path_status_str(st32), ex32 ? "true" : "false",
             has_appv ? "true" : "false", (unsigned)appv_enabled,
             (unsigned)(has_applocker ? applocker_exe : 0U), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1218.013 mavinject proxy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1218.013 App-V mavinject probe requires a Windows host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1218_013_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "mavinject_proxy_execution_audit", "t1218-013-mavinject-proxy", ctx->telemetry_json);
}

static int probe_t1218_013_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1218_013_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1218_013 = {
    .plugin_id           = "plugin-mitre-t1218-013-mavinject-proxy",
    .name                = "System Binary Proxy Execution: Mavinject Proxy Execution Probe",
    .technique_id        = "T1218.013",
    .tactic              = "defense_evasion",
    .description         = "Windows-only atomic probe auditing System32/SysWOW64 mavinject.exe presence, App-V Client policy keys, and AppLocker execution controls",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1218_013_pre_check,
    .execute             = probe_t1218_013_execute,
    .gather_evidence     = probe_t1218_013_gather_evidence,
    .cleanup             = probe_t1218_013_cleanup,
    .verify_zero_residue = probe_t1218_013_verify_zero_residue,
};
