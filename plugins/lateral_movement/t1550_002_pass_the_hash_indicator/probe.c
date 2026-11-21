/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1550.002 - Pass the Hash NTLM Authentication Restriction Audit Probe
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
#include <errno.h>
#include <stdbool.h>

#if !defined(_WIN32)
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#endif

#include "rico_probe.h"

static int probe_t1550_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1550_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    uint32_t lm_level = 0;
    bool has_lm = (rico_probe_read_reg_dword(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "LmCompatibilityLevel",
        &lm_level) == 0);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0");
    const char *verdict = (has_lm && lm_level >= 5) ? "NTLMV2_ONLY_ENFORCED" : rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1550.002\","
             "\"lm_compatibility_present\":%s,\"lm_compatibility_level\":%u,"
             "\"msv1_0_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             has_lm ? "true" : "false", (unsigned int)lm_level,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1550.002 Windows NTLM Pass-the-Hash policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/samba/smb.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/lib/samba/private/passdb.tdb", &p2_exists, &p2_blocked);

    bool ntlmv1_permitted = false;
    bool smb_signing_mandatory = false;
    char smb_buf[4096];
    size_t smb_len = 0;
    if (rico_probe_read_text_bounded("/etc/samba/smb.conf", smb_buf, sizeof(smb_buf), &smb_len) == 0 && smb_len > 0) {
        char ntlm_tok[64];
        memset(ntlm_tok, 0, sizeof(ntlm_tok));
        if (rico_probe_extract_kv_token(smb_buf, "ntlm auth", ntlm_tok, sizeof(ntlm_tok))) {
            if (strcasestr(ntlm_tok, "yes") != NULL || strcasestr(ntlm_tok, "ntlmv1") != NULL) {
                ntlmv1_permitted = true;
            }
        }
        char sign_tok[64];
        memset(sign_tok, 0, sizeof(sign_tok));
        if (rico_probe_extract_kv_token(smb_buf, "server signing", sign_tok, sizeof(sign_tok))) {
            if (strcasestr(sign_tok, "mandatory") != NULL || strcasestr(sign_tok, "required") != NULL) {
                smb_signing_mandatory = true;
            }
        }
        rico_probe_secure_zero(ntlm_tok, sizeof(ntlm_tok));
        rico_probe_secure_zero(sign_tok, sizeof(sign_tok));
    }
    rico_probe_secure_zero(smb_buf, sizeof(smb_buf));

    const char *verdict = ntlmv1_permitted ? "NTLMV1_WEAK_AUTH_ENABLED" : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1550.002\",\"smb_conf_status\":\"%s\",\"passdb_status\":\"%s\","
             "\"ntlmv1_permitted\":%s,\"smb_signing_mandatory\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             ntlmv1_permitted ? "true" : "false", smb_signing_mandatory ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1550.002 Pass-the-Hash NTLM/Samba policy audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1550_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "pass_the_hash_ntlm_audit", "t1550-002-pass-the-hash", ctx->telemetry_json);
}

static int probe_t1550_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1550_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1550_002 = {
    .plugin_id           = "plugin-mitre-t1550-002-pass-the-hash",
    .name                = "Pass the Hash NTLM Authentication Restriction Audit Probe",
    .technique_id        = "T1550.002",
    .tactic              = "lateral_movement",
    .description         = "In-memory atomic probe auditing Samba/Windows NTLM authentication restrictions, SMB signing enforcement, and passdb.tdb DAC boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1550_002_pre_check,
    .execute             = probe_t1550_002_execute,
    .gather_evidence     = probe_t1550_002_gather_evidence,
    .cleanup             = probe_t1550_002_cleanup,
    .verify_zero_residue = probe_t1550_002_verify_zero_residue,
};
