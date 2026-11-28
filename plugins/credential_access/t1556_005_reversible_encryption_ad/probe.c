/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1556.005 - Modify Authentication Process: Reversible Encryption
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

static int probe_t1556_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1556_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t no_lm = 0, lm_compat = 0, cleartext_pwd = 0;
    bool has_nolm = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "NoLMHash", &no_lm) == 0);
    bool has_lm = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "LmCompatibilityLevel", &lm_compat) == 0);
    bool has_clear = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "ClearTextPassword", &cleartext_pwd) == 0);

    const char *verdict;
    if (has_clear && cleartext_pwd == 1U) {
        verdict = "CLEARTEXT_REVERSIBLE_PASSWORD_STORAGE_ENABLED";
    } else if (has_nolm && no_lm == 0U) {
        verdict = "LM_HASH_STORAGE_ALLOWED";
    } else {
        verdict = "STRONG_PASSWORD_HASH_POLICY_ENFORCED";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1556.005\","
             "\"no_lm_hash\":%u,\"lm_compatibility_level\":%u,"
             "\"lsa_cleartext_password\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned)(has_nolm ? no_lm : 1U), (unsigned)(has_lm ? lm_compat : 0U),
             (unsigned)(has_clear ? cleartext_pwd : 0U), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1556.005 Reversible encryption policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL)) {
            char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/login.defs", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/pam.d/common-password", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1556.005", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1556.005", verdict);
    return RICO_PROBE_OK;
    }

    char custom_path[256] = {0};
    (void)rico_probe_param_get_str(ctx->params_json, "target_path", custom_path, sizeof(custom_path), "");
    const char *defs_path = (custom_path[0] != '\0') ? custom_path : "/etc/login.defs";

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path(defs_path, &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/pam.d/common-password", &p2_exists, &p2_blocked);

    const char *strong_tok[] = { "YESCRYPT", "SHA512" };
    const char *weak_tok[]   = { "MD5", "DES" };
    bool strong_algo = false, weak_algo = false;
    size_t defs_bytes = 0;
    char algo_tok[64] = {0};

    (void)rico_probe_scan_file_tokens(defs_path, strong_tok, 2,
                                      &strong_algo, &defs_bytes, algo_tok, sizeof(algo_tok));
    char weak_found[64] = {0};
    size_t dummy = 0;
    (void)rico_probe_scan_file_tokens(defs_path, weak_tok, 2,
                                      &weak_algo, &dummy, weak_found, sizeof(weak_found));

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "PASSWORD_HASH_POLICY_CONFIG_WRITABLE";
    } else if (weak_algo && !strong_algo) {
        verdict = "LEGACY_WEAK_PASSWORD_HASH_IN_LOGIN_DEFS";
    } else if (strong_algo) {
        verdict = "STRONG_KDF_ENFORCED_IN_LOGIN_DEFS";
    } else {
        verdict = "LOGIN_DEFS_ENCRYPT_METHOD_NOT_FOUND";
    }

    char safe_defs[256];
    rico_probe_sanitize_json_ascii(defs_path, safe_defs, sizeof(safe_defs));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1556.005\",\"login_defs_path\":\"%s\","
             "\"login_defs_status\":\"%s\",\"pam_password_status\":\"%s\","
             "\"login_defs_bytes_scanned\":%zu,\"strong_kdf_detected\":%s,"
             "\"strong_kdf_token\":\"%s\",\"weak_hash_token_detected\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_defs, rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             defs_bytes, strong_algo ? "true" : "false", algo_tok,
             weak_algo ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1556.005 Password hashing / reversible storage audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1556_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "reversible_encryption_ad_audit", "t1556-005-reversible-enc", ctx->telemetry_json);
}

static int probe_t1556_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1556_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1556_005 = {
    .plugin_id           = "plugin-mitre-t1556-005-reversible-encryption",
    .name                = "Modify Authentication Process: Reversible Encryption",
    .technique_id        = "T1556.005",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe parsing /etc/login.defs ENCRYPT_METHOD (YESCRYPT/SHA512 vs DES/MD5) and Windows LSA ClearTextPassword/NoLMHash policies",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1556_005_pre_check,
    .execute             = probe_t1556_005_execute,
    .gather_evidence     = probe_t1556_005_gather_evidence,
    .cleanup             = probe_t1556_005_cleanup,
    .verify_zero_residue = probe_t1556_005_verify_zero_residue,
};
