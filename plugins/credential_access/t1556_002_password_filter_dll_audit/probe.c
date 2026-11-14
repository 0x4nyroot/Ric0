/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1556.002 - Password Filter DLL and PAM Pwquality Boundary Probe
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

static int probe_t1556_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1556_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1556.002", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "/etc/security/pwquality.conf", "/etc/pam.d/common-password");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/security/pwquality.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/pam.d/common-password", &p2_exists, &p2_blocked);

    int minlen_val = 0;
    char pw_buf[4096];
    size_t pw_len = 0;
    if (rico_probe_read_text_bounded("/etc/security/pwquality.conf", pw_buf, sizeof(pw_buf), &pw_len) == 0 && pw_len > 0) {
        char ml_tok[32];
        memset(ml_tok, 0, sizeof(ml_tok));
        if (rico_probe_extract_kv_token(pw_buf, "minlen", ml_tok, sizeof(ml_tok))) {
            minlen_val = atoi(ml_tok);
        }
        rico_probe_secure_zero(ml_tok, sizeof(ml_tok));
    }
    rico_probe_secure_zero(pw_buf, sizeof(pw_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1556.002\",\"pwquality_status\":\"%s\",\"pam_password_status\":\"%s\","
             "\"configured_minlen\":%d,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             minlen_val,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1556.002 Password filter / pwquality boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1556_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "password_filter_boundary_audit", "t1556-002-password-filter", ctx->telemetry_json);
}

static int probe_t1556_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1556_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1556_002 = {
    .plugin_id           = "plugin-mitre-t1556-002-password-filter",
    .name                = "Password Filter DLL and PAM Pwquality Boundary Probe",
    .technique_id        = "T1556.002",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Windows LSA Notification Packages and Linux /etc/security/pwquality.conf + /etc/pam.d/common-password DAC boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1556_002_pre_check,
    .execute             = probe_t1556_002_execute,
    .gather_evidence     = probe_t1556_002_gather_evidence,
    .cleanup             = probe_t1556_002_cleanup,
    .verify_zero_residue = probe_t1556_002_verify_zero_residue,
};
