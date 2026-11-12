/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1078.004 - Valid Accounts Cloud Identity Token Exposure Audit Probe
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

static int probe_t1078_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1078_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx,
        "T1078.004",
        RICO_REG_HKLM,
        "Software\\Amazon\\AWSCLI",
        NULL,
        NULL
    );
#else
    const char *aws_tok = getenv("AWS_SESSION_TOKEN");
    const char *aws_key = getenv("AWS_ACCESS_KEY_ID");
    const char *gcp_cred = getenv("GOOGLE_APPLICATION_CREDENTIALS");
    const char *az_cli = getenv("AZURE_CLIENT_SECRET");
    int cloud_env_vars_set =
        ((aws_tok && aws_tok[0]) ? 1 : 0) +
        ((aws_key && aws_key[0]) ? 1 : 0) +
        ((gcp_cred && gcp_cred[0]) ? 1 : 0) +
        ((az_cli && az_cli[0]) ? 1 : 0);

    bool sa_exists = false, sa_blocked = false;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/run/secrets/kubernetes.io/serviceaccount/token", &sa_exists, &sa_blocked);
    bool env_exists = false, env_blocked = false;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/environment", &env_exists, &env_blocked);
    const char *verdict = (cloud_env_vars_set > 0 || sa_exists)
        ? "CLOUD_IDENTITY_MATERIAL_PRESENT"
        : rico_probe_boundary_verdict(st1, st2);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1078.004\",\"cloud_env_vars_set\":%d,\"k8s_sa_token_status\":\"%s\",\"k8s_sa_token_exists\":%s,\"etc_env_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             cloud_env_vars_set,
             rico_probe_path_status_str(st1),
             sa_exists ? "true" : "false",
             rico_probe_path_status_str(st2),
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1078.004 cloud identity exposure audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1078_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "cloud_accounts_token_audit", "t1078-004-cloudacct-audit", ctx->telemetry_json);
}

static int probe_t1078_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1078_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1078_004 = {
    .plugin_id           = "plugin-mitre-t1078-004-cloud-accounts",
    .name                = "Valid Accounts Cloud Identity Token Exposure Audit Probe",
    .technique_id        = "T1078.004",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing cloud session tokens in environment variables and Kubernetes serviceaccount mounts",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1078_004_pre_check,
    .execute             = probe_t1078_004_execute,
    .gather_evidence     = probe_t1078_004_gather_evidence,
    .cleanup             = probe_t1078_004_cleanup,
    .verify_zero_residue = probe_t1078_004_verify_zero_residue,
};
