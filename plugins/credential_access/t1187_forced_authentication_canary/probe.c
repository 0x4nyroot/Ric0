/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1187 - Forced Authentication Outbound SMB/WebDAV Restriction Probe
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
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1187_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1187_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t restrict_ntlm = 0;
    bool has_restrict = (rico_probe_read_reg_dword(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0",
        "RestrictSendingNTLMTraffic",
        &restrict_ntlm) == 0);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0");
    const char *verdict = (has_restrict && restrict_ntlm == 2) ? "OUTBOUND_NTLM_DENIED" : rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1187\","
             "\"restrict_sending_ntlm_present\":%s,\"restrict_sending_ntlm_val\":%u,"
             "\"msv1_0_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             has_restrict ? "true" : "false", (unsigned int)restrict_ntlm,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1187 Windows outbound NTLM coercion policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/fstab", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/auto.master", &p2_exists, &p2_blocked);

    bool unc_cifs_in_fstab = false;
    char fs_buf[4096];
    size_t fs_len = 0;
    if (rico_probe_read_text_bounded("/etc/fstab", fs_buf, sizeof(fs_buf), &fs_len) == 0 && fs_len > 0) {
        if (strstr(fs_buf, "cifs") != NULL || strstr(fs_buf, "davfs") != NULL) {
            unc_cifs_in_fstab = true;
        }
    }
    rico_probe_secure_zero(fs_buf, sizeof(fs_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1187\",\"fstab_status\":\"%s\",\"automaster_status\":\"%s\","
             "\"cifs_or_davfs_in_fstab\":%s,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             unc_cifs_in_fstab ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1187 Forced authentication CIFS/WebDAV mount audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1187_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "forced_authentication_audit", "t1187-forced-auth", ctx->telemetry_json);
}

static int probe_t1187_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1187_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1187 = {
    .plugin_id           = "plugin-mitre-t1187-forced-authentication",
    .name                = "Forced Authentication Outbound SMB/WebDAV Restriction Probe",
    .technique_id        = "T1187",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Windows RestrictSendingNTLMTraffic and Linux /etc/fstab + /etc/auto.master CIFS/WebDAV auto-mount coercion vectors",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1187_pre_check,
    .execute             = probe_t1187_execute,
    .gather_evidence     = probe_t1187_gather_evidence,
    .cleanup             = probe_t1187_cleanup,
    .verify_zero_residue = probe_t1187_verify_zero_residue,
};
