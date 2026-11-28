/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1003.004 - OS Credential Dumping: LSA Secrets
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

static int probe_t1003_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1003_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *sysroot = getenv("SystemRoot");
    if (!sysroot || !sysroot[0]) sysroot = "C:\\Windows";

    char regback_sec[512], repair_sec[512];
    snprintf(regback_sec, sizeof(regback_sec), "%.440s\\System32\\config\\RegBack\\SECURITY", sysroot);
    snprintf(repair_sec, sizeof(repair_sec), "%.440s\\Repair\\SECURITY", sysroot);

    bool rb_ex = false, rb_blk = true;
    rico_probe_path_status_t st_rb = rico_probe_audit_path(regback_sec, &rb_ex, &rb_blk);
    bool rp_ex = false, rp_blk = true;
    rico_probe_path_status_t st_rp = rico_probe_audit_path(repair_sec, &rp_ex, &rp_blk);

    rico_probe_path_status_t sec_secrets_reg = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SECURITY\\Policy\\Secrets");

    uint32_t run_as_ppl = 0, wdigest_use_logon = 99;
    bool has_ppl = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "RunAsPPL", &run_as_ppl) == 0);
    bool has_wdigest = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest",
        "UseLogonCredential", &wdigest_use_logon) == 0);

    const char *verdict;
    if (sec_secrets_reg == RICO_PATH_WRITABLE || (rb_ex && !rb_blk) || (rp_ex && !rp_blk)) {
        verdict = "LSA_SECRETS_HIVE_OR_BACKUP_EXPOSED";
    } else if (has_wdigest && wdigest_use_logon == 1U) {
        verdict = "WDIGEST_CLEARTEXT_CREDENTIAL_CACHING_ENABLED";
    } else if (has_ppl && run_as_ppl >= 1U) {
        verdict = "LSA_PROTECTION_PPL_HARDENED";
    } else {
        verdict = "LSA_SECRETS_SYSTEM_ACL_ENFORCED_NO_PPL";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1003.004\","
             "\"security_secrets_reg_status\":\"%s\","
             "\"regback_security_status\":\"%s\",\"regback_exists\":%s,"
             "\"repair_security_status\":\"%s\",\"repair_exists\":%s,"
             "\"lsa_run_as_ppl_set\":%s,\"lsa_run_as_ppl\":%u,"
             "\"wdigest_use_logon_cred\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(sec_secrets_reg),
             rico_probe_path_status_str(st_rb), rb_ex ? "true" : "false",
             rico_probe_path_status_str(st_rp), rp_ex ? "true" : "false",
             has_ppl ? "true" : "false", (unsigned)run_as_ppl,
             (unsigned)(has_wdigest ? wdigest_use_logon : 0U), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1003.004 LSA Secrets / RunAsPPL audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1003.004 LSA Secrets registry audit requires a Windows host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1003_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "lsa_secrets_access_audit", "t1003-004-lsa-secrets", ctx->telemetry_json);
}

static int probe_t1003_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1003_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1003_004 = {
    .plugin_id           = "plugin-mitre-t1003-004-lsa-secrets",
    .name                = "OS Credential Dumping: LSA Secrets",
    .technique_id        = "T1003.004",
    .tactic              = "credential_access",
    .description         = "Windows-only atomic probe auditing HKLM\\SECURITY\\Policy\\Secrets ACLs, RunAsPPL LSA protection, WDigest UseLogonCredential, and RegBack hive exposure",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1003_004_pre_check,
    .execute             = probe_t1003_004_execute,
    .gather_evidence     = probe_t1003_004_gather_evidence,
    .cleanup             = probe_t1003_004_cleanup,
    .verify_zero_residue = probe_t1003_004_verify_zero_residue,
};
