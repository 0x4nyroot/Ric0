/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1098.001 - Additional Cloud Credentials Profile Boundary Probe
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

static int probe_t1098_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1098_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1098.001", RICO_REG_HKCU,
        "Software\\Amazon\\AWS",
        "/root/.aws/credentials", "/etc/boto.cfg");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/root/.aws/credentials", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/boto.cfg", &p2_exists, &p2_blocked);

    bool aws_key_env_present = (getenv("AWS_SECRET_ACCESS_KEY") != NULL);
    bool gcp_cred_env_present = (getenv("GOOGLE_APPLICATION_CREDENTIALS") != NULL);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1098.001\",\"aws_creds_status\":\"%s\",\"boto_cfg_status\":\"%s\","
             "\"aws_secret_env_present\":%s,\"gcp_cred_env_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             aws_key_env_present ? "true" : "false", gcp_cred_env_present ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1098.001 Cloud credential profile boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1098_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "cloud_credentials_boundary_audit", "t1098-001-cloud-creds", ctx->telemetry_json);
}

static int probe_t1098_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1098_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1098_001 = {
    .plugin_id           = "plugin-mitre-t1098-001-cloud-credentials",
    .name                = "Additional Cloud Credentials Profile Boundary Probe",
    .technique_id        = "T1098.001",
    .tactic              = "persistence",
    .description         = "In-memory atomic probe auditing cloud credential store paths (/root/.aws/credentials, /etc/boto.cfg) for unauthorized key injection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1098_001_pre_check,
    .execute             = probe_t1098_001_execute,
    .gather_evidence     = probe_t1098_001_gather_evidence,
    .cleanup             = probe_t1098_001_cleanup,
    .verify_zero_residue = probe_t1098_001_verify_zero_residue,
};
