/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1578.002 - Modify Cloud Compute Infrastructure: Delete Cloud Snapshot Guardrail Probe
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

static int probe_t1578_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1578_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1578.002", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\VSS\\Diag",
        "/etc/boto.cfg", "/root/.aws/config");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/boto.cfg", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/root/.aws/config", &p2_exists, &p2_blocked);

    const char *home = getenv("HOME");
    bool user_aws_creds_readable = false;
    if (home && home[0]) {
        char aws_cred[512];
        snprintf(aws_cred, sizeof(aws_cred), "%.460s/.aws/credentials", home);
        user_aws_creds_readable = (access(aws_cred, R_OK) == 0);
    }

    const char *verdict = user_aws_creds_readable ? "USER_AWS_CREDENTIALS_READABLE_LOCAL"
                        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1152];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1578.002\",\"boto_cfg_status\":\"%s\",\"root_aws_cfg_status\":\"%s\","
             "\"user_aws_credentials_readable\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             user_aws_creds_readable ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1578.002 Delete cloud snapshot guardrail audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1578_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "delete_cloud_snapshot_guardrail", "t1578-002-delete-snapshot", ctx->telemetry_json);
}

static int probe_t1578_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1578_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1578_002 = {
    .plugin_id           = "plugin-mitre-t1578-002-delete-cloud-snapshot",
    .name                = "Modify Cloud Compute Infrastructure: Delete Cloud Snapshot Guardrail Probe",
    .technique_id        = "T1578.002",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing /etc/boto.cfg and /root/.aws/config DAC boundaries against cloud snapshot deletion",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1578_002_pre_check,
    .execute             = probe_t1578_002_execute,
    .gather_evidence     = probe_t1578_002_gather_evidence,
    .cleanup             = probe_t1578_002_cleanup,
    .verify_zero_residue = probe_t1578_002_verify_zero_residue,
};
