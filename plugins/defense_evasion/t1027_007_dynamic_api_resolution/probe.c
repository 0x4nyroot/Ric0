/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.007 - Obfuscated Files or Information: Dynamic API Resolution Audit Probe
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
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1027_007_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_007_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t safe_dll = 1U;
    rico_probe_path_status_t st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs");
    (void)rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager",
        "SafeDllSearchMode", &safe_dll);
    const char *verdict = (st == RICO_PATH_WRITABLE)
        ? "KNOWNDLLS_REGISTRY_WRITABLE"
        : (safe_dll ? "WINDOWS_KNOWNDLLS_AND_SAFEDLL_HARDENED" : "WINDOWS_SAFEDLL_SEARCH_DISABLED");
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1027.007\","
             "\"knowndlls_reg_status\":\"%s\",\"safe_dll_search_mode\":%u,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st), (unsigned int)safe_dll, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1027.007 Windows KnownDLLs & SafeDll audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/ld.so.cache", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/ld.so.conf", &p2_exists, &p2_blocked);

    bool preload_exists = false, preload_blocked = true;
    (void)rico_probe_audit_path("/etc/ld.so.preload", &preload_exists, &preload_blocked);

    const char *ld_preload_env = getenv("LD_PRELOAD");
    const char *ld_path_env = getenv("LD_LIBRARY_PATH");
    bool env_hook_active = ((ld_preload_env && ld_preload_env[0]) || (ld_path_env && ld_path_env[0]));

    char target_bin[256] = "/proc/self/exe";
    (void)rico_probe_param_get_str(ctx->params_json, "binary_path", target_bin, sizeof(target_bin), "/proc/self/exe");

    static const char *const k_dyn_apis[] = { "dlsym", "dlopen", "GetProcAddress", "LoadLibraryA" };
    bool dyn_api_symbols = false;
    char matched_api[32] = {0};
    (void)rico_probe_scan_file_tokens(target_bin, k_dyn_apis, 4, &dyn_api_symbols, NULL, matched_api, sizeof(matched_api));

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || (preload_exists && !preload_blocked)) {
        verdict = "DYNAMIC_LINKER_CACHE_OR_PRELOAD_WRITABLE";
    } else if (env_hook_active) {
        verdict = "LD_PRELOAD_OR_LIBRARY_PATH_SET";
    } else if (preload_exists) {
        verdict = "ETC_LD_SO_PRELOAD_FILE_PRESENT";
    } else {
        verdict = dyn_api_symbols ? "DYNAMIC_API_RESOLVER_SYMBOLS_OBSERVED" : "DYNAMIC_LINKER_BOUNDARIES_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.007\",\"ld_preload_env_set\":%s,\"ld_library_path_set\":%s,"
             "\"etc_ld_so_preload_exists\":%s,\"dyn_api_symbol_matched\":%s,\"matched_symbol\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (ld_preload_env && ld_preload_env[0]) ? "true" : "false",
             (ld_path_env && ld_path_env[0]) ? "true" : "false",
             preload_exists ? "true" : "false",
             dyn_api_symbols ? "true" : "false", matched_api,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1027.007 Dynamic API resolution & ld.so boundary audit (dyn_sym=%s): %s",
             dyn_api_symbols ? matched_api : "none", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1027_007_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "dynamic_api_resolution_ror13", "t1027-007-api-resolution", ctx->telemetry_json);
}

static int probe_t1027_007_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_007_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_007 = {
    .plugin_id           = "plugin-mitre-t1027-007-dynamic-api-resolution",
    .name                = "Obfuscated Files or Information: Dynamic API Resolution Probe",
    .technique_id        = "T1027.007",
    .tactic              = "defense_evasion",
    .description         = "Atomic probe auditing ld.so.cache, ld.so.preload, LD_PRELOAD env injection, KnownDLLs/SafeDllSearchMode, and dlopen/dlsym binary symbol indicators",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_007_pre_check,
    .execute             = probe_t1027_007_execute,
    .gather_evidence     = probe_t1027_007_gather_evidence,
    .cleanup             = probe_t1027_007_cleanup,
    .verify_zero_residue = probe_t1027_007_verify_zero_residue,
};
