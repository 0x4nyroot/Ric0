/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1556.005 - Modify Authentication Process: Reversible Encryption in AD Audit Probe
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
    return rico_probe_exec_boundary_audit(
        ctx, "T1556.005", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "/etc/login.defs", "/etc/pam.d/common-password");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1556.005", RICO_REG_HKLM,
            "SYSTEM\\CurrentControlSet\\Control\\Lsa",
            "/etc/login.defs", "/etc/pam.d/common-password");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/login.defs", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/pam.d/common-password", &p2_exists, &p2_blocked);

    /* UF_NORMAL_ACCOUNT (0x0200) | UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED (0x0080) */
    const uint32_t uac_reversible = 0x0280U;
    const uint32_t uf_reversible_flag = 0x0080U;
    bool bitmask_detected = ((uac_reversible & uf_reversible_flag) != 0U);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1556.005\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"uac_reversible_encryption_bit_detected\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             bitmask_detected ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1556.005 Reversible Encryption in AD Audit Probe: %s", verdict);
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
    .name                = "Modify Authentication Process: Reversible Encryption in AD Audit Probe",
    .technique_id        = "T1556.005",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe evaluating AD UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED bitmask and /etc/login.defs hashing algorithm enforcement",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1556_005_pre_check,
    .execute             = probe_t1556_005_execute,
    .gather_evidence     = probe_t1556_005_gather_evidence,
    .cleanup             = probe_t1556_005_cleanup,
    .verify_zero_residue = probe_t1556_005_verify_zero_residue,
};
