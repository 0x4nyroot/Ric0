/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1556.003 - Pluggable Authentication Modules (PAM) Backdoor Audit Probe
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

static int probe_t1556_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1556_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1556.003", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "/etc/pam.d/sshd", "/etc/pam.d/sudo");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/pam.d/sshd", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/pam.d/sudo", &p2_exists, &p2_blocked);

    bool pam_permit_found = false;
    bool pam_exec_found = false;
    char pam_buf[4096];
    size_t pam_len = 0;
    if (rico_probe_read_text_bounded("/etc/pam.d/sshd", pam_buf, sizeof(pam_buf), &pam_len) == 0 && pam_len > 0) {
        if (strstr(pam_buf, "pam_permit.so") != NULL) pam_permit_found = true;
        if (strstr(pam_buf, "pam_exec.so") != NULL) pam_exec_found = true;
    }
    rico_probe_secure_zero(pam_buf, sizeof(pam_buf));

    const char *verdict = pam_permit_found ? "PAM_PERMIT_BYPASS_DETECTED" : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1556.003\",\"pam_sshd_status\":\"%s\",\"pam_sudo_status\":\"%s\","
             "\"pam_permit_in_sshd\":%s,\"pam_exec_in_sshd\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             pam_permit_found ? "true" : "false", pam_exec_found ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1556.003 PAM stack integrity audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1556_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "pam_stack_backdoor_audit", "t1556-003-pam-backdoor", ctx->telemetry_json);
}

static int probe_t1556_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1556_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1556_003 = {
    .plugin_id           = "plugin-mitre-t1556-003-pam-backdoor",
    .name                = "Pluggable Authentication Modules (PAM) Backdoor Audit Probe",
    .technique_id        = "T1556.003",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing /etc/pam.d/sshd and /etc/pam.d/sudo for pam_permit.so/pam_exec.so injection and DAC write protection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1556_003_pre_check,
    .execute             = probe_t1556_003_execute,
    .gather_evidence     = probe_t1556_003_gather_evidence,
    .cleanup             = probe_t1556_003_cleanup,
    .verify_zero_residue = probe_t1556_003_verify_zero_residue,
};
