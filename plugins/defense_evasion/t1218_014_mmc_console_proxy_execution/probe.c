/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1218.014 - System Binary Proxy Execution: MMC Console Proxy Execution Probe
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

static int probe_t1218_014_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1218_014_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *sysroot = getenv("SystemRoot");
    if (!sysroot || !sysroot[0]) sysroot = "C:\\Windows";

    char mmc_path[512];
    snprintf(mmc_path, sizeof(mmc_path), "%.460s\\System32\\mmc.exe", sysroot);

    bool mmc_exists = false, mmc_blocked = true;
    rico_probe_path_status_t mmc_st = rico_probe_audit_path(mmc_path, &mmc_exists, &mmc_blocked);

    uint32_t hkcu_restrict = 0, hkcu_author = 0, hklm_restrict = 0;
    bool has_hkcu_restrict = (rico_probe_read_reg_dword(
        RICO_REG_HKCU, "Software\\Policies\\Microsoft\\MMC",
        "RestrictToPermittedSnapins", &hkcu_restrict) == 0);
    bool has_hkcu_author = (rico_probe_read_reg_dword(
        RICO_REG_HKCU, "Software\\Policies\\Microsoft\\MMC",
        "RestrictAuthorMode", &hkcu_author) == 0);
    bool has_hklm_restrict = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\MMC",
        "RestrictToPermittedSnapins", &hklm_restrict) == 0);

    rico_probe_path_status_t msc_hkcu = rico_probe_audit_reg_write(
        RICO_REG_HKCU, "Software\\Classes\\MSCFile\\shell\\open\\command");

    const char *verdict;
    if (mmc_exists && !mmc_blocked) {
        verdict = "MMC_BINARY_WRITABLE";
    } else if (msc_hkcu == RICO_PATH_WRITABLE) {
        verdict = "MSC_FILE_HANDLER_HIJACK_SURFACE";
    } else if ((has_hkcu_restrict && hkcu_restrict == 1) ||
               (has_hklm_restrict && hklm_restrict == 1) ||
               (has_hkcu_author && hkcu_author == 1)) {
        verdict = "MMC_SNAPIN_RESTRICTIONS_ENFORCED";
    } else {
        verdict = "MMC_UNRESTRICTED_AUTHOR_MODE";
    }

    char safe_mmc[512];
    rico_probe_sanitize_json_ascii(mmc_path, safe_mmc, sizeof(safe_mmc));

    char telemetry[1408];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1218.014\","
             "\"mmc_path\":\"%s\",\"mmc_status\":\"%s\",\"mmc_exists\":%s,"
             "\"hkcu_restrict_permitted_snapins\":%u,\"hkcu_restrict_author_mode\":%u,"
             "\"hklm_restrict_permitted_snapins\":%u,\"hkcu_msc_handler_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_mmc, rico_probe_path_status_str(mmc_st), mmc_exists ? "true" : "false",
             (unsigned)(has_hkcu_restrict ? hkcu_restrict : 0U),
             (unsigned)(has_hkcu_author ? hkcu_author : 0U),
             (unsigned)(has_hklm_restrict ? hklm_restrict : 0U),
             rico_probe_path_status_str(msc_hkcu), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1218.014 MMC snap-in policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1218.014 MMC console proxy probe requires a Windows host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1218_014_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "mmc_console_proxy_execution_audit", "t1218-014-mmc-console-proxy", ctx->telemetry_json);
}

static int probe_t1218_014_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1218_014_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1218_014 = {
    .plugin_id           = "plugin-mitre-t1218-014-mmc-console-proxy",
    .name                = "System Binary Proxy Execution: MMC Console Proxy Execution Probe",
    .technique_id        = "T1218.014",
    .tactic              = "defense_evasion",
    .description         = "Windows-only atomic probe auditing mmc.exe permissions, RestrictToPermittedSnapins/RestrictAuthorMode GPO policies, and .msc handler ACLs",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1218_014_pre_check,
    .execute             = probe_t1218_014_execute,
    .gather_evidence     = probe_t1218_014_gather_evidence,
    .cleanup             = probe_t1218_014_cleanup,
    .verify_zero_residue = probe_t1218_014_verify_zero_residue,
};
