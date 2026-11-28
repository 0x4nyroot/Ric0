/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1003.005 - OS Credential Dumping: Cached Domain Credentials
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

static int probe_t1003_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1003_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char raw_cached[32] = {0};
    bool has_cached = (rico_probe_read_reg_str(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
        "CachedLogonsCount", raw_cached, sizeof(raw_cached)) == 0);
    int cached_count = has_cached ? atoi(raw_cached) : -1;

    uint32_t lm_compat = 0;
    bool has_lm = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "LmCompatibilityLevel", &lm_compat) == 0);

    rico_probe_path_status_t sec_cache = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SECURITY\\Cache");
    rico_probe_path_status_t winlogon_reg = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon");

    const char *verdict;
    if (sec_cache == RICO_PATH_WRITABLE || winlogon_reg == RICO_PATH_WRITABLE) {
        verdict = "SECURITY_CACHE_OR_WINLOGON_WRITABLE";
    } else if (has_cached && cached_count == 0) {
        verdict = "CACHED_DOMAIN_LOGONS_DISABLED_HARDENED";
    } else if (has_cached && cached_count >= 4) {
        verdict = "MSCACHEV2_HIGH_CACHE_EXPOSURE";
    } else {
        verdict = "CACHED_DOMAIN_LOGONS_RESTRICTED";
    }

    char safe_cached[32];
    rico_probe_sanitize_json_ascii(raw_cached, safe_cached, sizeof(safe_cached));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1003.005\","
             "\"cached_logons_count_raw\":\"%s\",\"cached_logons_count\":%d,"
             "\"lm_compatibility_level\":%u,\"security_cache_reg_status\":\"%s\","
             "\"winlogon_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_cached, cached_count,
             (unsigned)(has_lm ? lm_compat : 0U),
             rico_probe_path_status_str(sec_cache),
             rico_probe_path_status_str(winlogon_reg), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1003.005 Cached Domain Credentials audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1003.005 Cached Domain Credentials (MSCacheV2) probe requires a Windows host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1003_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "cached_domain_credentials_audit", "t1003-005-cached-creds", ctx->telemetry_json);
}

static int probe_t1003_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1003_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1003_005 = {
    .plugin_id           = "plugin-mitre-t1003-005-cached-domain-creds",
    .name                = "OS Credential Dumping: Cached Domain Credentials",
    .technique_id        = "T1003.005",
    .tactic              = "credential_access",
    .description         = "Windows-only atomic probe auditing Winlogon CachedLogonsCount policy, LmCompatibilityLevel, and SECURITY\\Cache hive permissions",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1003_005_pre_check,
    .execute             = probe_t1003_005_execute,
    .gather_evidence     = probe_t1003_005_gather_evidence,
    .cleanup             = probe_t1003_005_cleanup,
    .verify_zero_residue = probe_t1003_005_verify_zero_residue,
};
