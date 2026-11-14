/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1098.004 - SSH Authorized Keys StrictModes and Boundary Probe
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

static int probe_t1098_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1098_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1098.004", RICO_REG_HKLM,
        "SOFTWARE\\OpenSSH",
        "/etc/ssh/sshd_config", "/root/.ssh/authorized_keys");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/ssh/sshd_config", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/root/.ssh/authorized_keys", &p2_exists, &p2_blocked);

    bool strict_modes_disabled = false;
    bool auth_keys_cmd_set = false;
    char ssh_buf[4096];
    size_t ssh_len = 0;
    if (rico_probe_read_text_bounded("/etc/ssh/sshd_config", ssh_buf, sizeof(ssh_buf), &ssh_len) == 0 && ssh_len > 0) {
        char sm_tok[64];
        memset(sm_tok, 0, sizeof(sm_tok));
        if (rico_probe_extract_kv_token(ssh_buf, "StrictModes", sm_tok, sizeof(sm_tok))) {
            if (strcasestr(sm_tok, "no") != NULL) strict_modes_disabled = true;
        }
        char akc_tok[64];
        memset(akc_tok, 0, sizeof(akc_tok));
        if (rico_probe_extract_kv_token(ssh_buf, "AuthorizedKeysCommand", akc_tok, sizeof(akc_tok))) {
            if (strcasestr(akc_tok, "none") == NULL) auth_keys_cmd_set = true;
        }
        rico_probe_secure_zero(sm_tok, sizeof(sm_tok));
        rico_probe_secure_zero(akc_tok, sizeof(akc_tok));
    }
    rico_probe_secure_zero(ssh_buf, sizeof(ssh_buf));

    const char *verdict = strict_modes_disabled ? "SSH_STRICT_MODES_DISABLED" : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1098.004\",\"sshd_config_status\":\"%s\",\"root_auth_keys_status\":\"%s\","
             "\"strict_modes_disabled\":%s,\"authorized_keys_command_set\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             strict_modes_disabled ? "true" : "false", auth_keys_cmd_set ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1098.004 SSH AuthorizedKeys / StrictModes audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1098_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ssh_authorized_keys_audit", "t1098-004-ssh-keys", ctx->telemetry_json);
}

static int probe_t1098_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1098_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1098_004 = {
    .plugin_id           = "plugin-mitre-t1098-004-ssh-authorized-keys",
    .name                = "SSH Authorized Keys StrictModes and Boundary Probe",
    .technique_id        = "T1098.004",
    .tactic              = "persistence",
    .description         = "In-memory atomic probe auditing /etc/ssh/sshd_config StrictModes/AuthorizedKeysCommand settings and authorized_keys DAC protections",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1098_004_pre_check,
    .execute             = probe_t1098_004_execute,
    .gather_evidence     = probe_t1098_004_gather_evidence,
    .cleanup             = probe_t1098_004_cleanup,
    .verify_zero_residue = probe_t1098_004_verify_zero_residue,
};
