/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1218.009 - System Binary Proxy Execution: Regsvcs/Regasm Proxy Execution Probe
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

static int probe_t1218_009_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1218_009_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *sysroot = getenv("SystemRoot");
    if (!sysroot || !sysroot[0]) sysroot = "C:\\Windows";

    char regsvcs[512], regasm[512];
    snprintf(regsvcs, sizeof(regsvcs), "%.440s\\Microsoft.NET\\Framework64\\v4.0.30319\\RegSvcs.exe", sysroot);
    snprintf(regasm, sizeof(regasm), "%.440s\\Microsoft.NET\\Framework64\\v4.0.30319\\RegAsm.exe", sysroot);

    bool ex_svcs = false, blk_svcs = true;
    rico_probe_path_status_t st_svcs = rico_probe_audit_path(regsvcs, &ex_svcs, &blk_svcs);
    bool ex_asm = false, blk_asm = true;
    rico_probe_path_status_t st_asm = rico_probe_audit_path(regasm, &ex_asm, &blk_asm);

    uint32_t allow_sn_bypass = 0, applocker_exe = 0;
    bool has_sn = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\.NETFramework",
        "AllowStrongNameBypass", &allow_sn_bypass) == 0);
    bool has_applocker = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\SrpV2\\Exe",
        "EnforcementMode", &applocker_exe) == 0);

    rico_probe_path_status_t dotnet_reg = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\.NETFramework");

    const char *verdict;
    if ((ex_svcs && !blk_svcs) || (ex_asm && !blk_asm) || dotnet_reg == RICO_PATH_WRITABLE) {
        verdict = "DOTNET_PROXY_OR_REG_WRITABLE";
    } else if (has_sn && allow_sn_bypass == 1 && !(has_applocker && applocker_exe == 1)) {
        verdict = "STRONG_NAME_BYPASS_ALLOWED";
    } else if (has_applocker && applocker_exe == 1) {
        verdict = "DOTNET_REGSVCS_REGASM_APPLOCKER_BLOCKED";
    } else if (ex_svcs || ex_asm) {
        verdict = "DOTNET_PROXY_BINARIES_PRESENT";
    } else {
        verdict = "DOTNET_PROXY_BINARIES_NOT_FOUND";
    }

    char safe_svcs[512];
    rico_probe_sanitize_json_ascii(regsvcs, safe_svcs, sizeof(safe_svcs));

    char telemetry[1408];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1218.009\","
             "\"regsvcs_path\":\"%s\",\"regsvcs_status\":\"%s\",\"regsvcs_exists\":%s,"
             "\"regasm_status\":\"%s\",\"regasm_exists\":%s,"
             "\"allow_strong_name_bypass_set\":%s,\"allow_strong_name_bypass\":%u,"
             "\"dotnet_reg_status\":\"%s\",\"applocker_exe_enforcement\":%u,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_svcs, rico_probe_path_status_str(st_svcs), ex_svcs ? "true" : "false",
             rico_probe_path_status_str(st_asm), ex_asm ? "true" : "false",
             has_sn ? "true" : "false", (unsigned)allow_sn_bypass,
             rico_probe_path_status_str(dotnet_reg),
             (unsigned)(has_applocker ? applocker_exe : 0U), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1218.009 RegSvcs/RegAsm proxy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1218.009 RegSvcs/RegAsm proxy probe requires a Windows host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1218_009_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "regsvcs_regasm_proxy_audit", "t1218-009-regsvcs-regasm", ctx->telemetry_json);
}

static int probe_t1218_009_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1218_009_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1218_009 = {
    .plugin_id           = "plugin-mitre-t1218-009-regsvcs-regasm-proxy",
    .name                = "System Binary Proxy Execution: Regsvcs/Regasm Proxy Execution Probe",
    .technique_id        = "T1218.009",
    .tactic              = "defense_evasion",
    .description         = "Windows-only atomic probe auditing .NET Framework v4 RegSvcs.exe/RegAsm.exe binaries, AllowStrongNameBypass policy, and AppLocker execution controls",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1218_009_pre_check,
    .execute             = probe_t1218_009_execute,
    .gather_evidence     = probe_t1218_009_gather_evidence,
    .cleanup             = probe_t1218_009_cleanup,
    .verify_zero_residue = probe_t1218_009_verify_zero_residue,
};
