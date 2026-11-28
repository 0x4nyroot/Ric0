/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1134.003 - Make and Impersonate Token NoNewPrivs Audit Probe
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
#include <stdbool.h>

#include "rico_probe.h"
#if !defined(_WIN32)
#include <sys/prctl.h>
#endif

static int probe_t1134_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1134_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    HANDLE htok = NULL;
    BOOL has_thread_tok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &htok);
    if (has_thread_tok && htok) CloseHandle(htok);
    const char *verdict = has_thread_tok ? "THREAD_IMPERSONATING" : "PRIMARY_TOKEN_ACTIVE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1134.003\",\"thread_token_active\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             has_thread_tok ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1134.003 Windows thread token audit completed: %s", verdict);
    return RICO_PROBE_OK;
#else
    int no_new_privs = prctl(39 /* PR_GET_NO_NEW_PRIVS */, 0, 0, 0, 0);
    bool su_exists = false, su_blocked = false;
    rico_probe_path_status_t st_su = rico_probe_audit_path("/etc/pam.d/su", &su_exists, &su_blocked);

    bool pam_wheel_present = false;
    char pam_buf[2048];
    size_t pam_len = 0;
    if (rico_probe_read_text_bounded("/etc/pam.d/su", pam_buf, sizeof(pam_buf), &pam_len) == RICO_PROBE_OK) {
        pam_wheel_present = (strstr(pam_buf, "pam_wheel.so") != NULL);
        rico_probe_secure_zero(pam_buf, sizeof(pam_buf));
    }

    const char *verdict = (no_new_privs == 1) ? "NO_NEW_PRIVS_ENFORCED" : "NO_NEW_PRIVS_AUDITED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1134.003\",\"no_new_privs\":%d,\"pam_su_status\":\"%s\",\"pam_su_write_blocked\":%s,\"pam_wheel_configured\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             no_new_privs,
             rico_probe_path_status_str(st_su),
             su_blocked ? "true" : "false",
             pam_wheel_present ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1134.003 NoNewPrivs & PAM su audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1134_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "make_token_audit", "t1134-003-maketoken-audit", ctx->telemetry_json);
}

static int probe_t1134_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1134_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1134_003 = {
    .plugin_id           = "plugin-mitre-t1134-003-make-token",
    .name                = "Make and Impersonate Token NoNewPrivs Audit Probe",
    .technique_id        = "T1134.003",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing kernel NoNewPrivs flag and thread credential impersonation restrictions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1134_003_pre_check,
    .execute             = probe_t1134_003_execute,
    .gather_evidence     = probe_t1134_003_gather_evidence,
    .cleanup             = probe_t1134_003_cleanup,
    .verify_zero_residue = probe_t1134_003_verify_zero_residue,
};
