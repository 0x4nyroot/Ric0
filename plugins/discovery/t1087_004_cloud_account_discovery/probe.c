/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1087.004 - Cloud Account CLI Profile Discovery Probe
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

static int probe_t1087_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1087_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    const char *gcp_cred = getenv("GOOGLE_APPLICATION_CREDENTIALS");
    const char *aws_prof = getenv("AWS_PROFILE");
    const char *az_cfg = getenv("AZURE_CONFIG_DIR");
    bool has_gcp = (gcp_cred != NULL && gcp_cred[0] != '\0');
    bool has_aws = (aws_prof != NULL && aws_prof[0] != '\0');
    bool has_az = (az_cfg != NULL && az_cfg[0] != '\0');
    int cloud_env_vars_set = (has_gcp ? 1 : 0) + (has_aws ? 1 : 0) + (has_az ? 1 : 0);

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(RICO_REG_HKLM, "Software\\Google\\CloudSDK");
    const char *verdict = rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1087.004\",\"reg_status\":\"%s\","
             "\"dacl_write_blocked\":%s,\"cloud_env_vars_set\":%d,\"gcp_env_present\":%s,"
             "\"aws_profile_present\":%s,\"azure_cfg_present\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st),
             (reg_st != RICO_PATH_WRITABLE) ? "true" : "false",
             cloud_env_vars_set,
             has_gcp ? "true" : "false",
             has_aws ? "true" : "false",
             has_az ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1087.004 cloud identity & DACL audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/boto.cfg", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/run/cloud-init/instance-data.json", &p2_exists, &p2_blocked);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1087.004\",\"cloud_env_vars_set\":%d,\"gcp_env_present\":%s,"
             "\"aws_profile_present\":%s,\"azure_cfg_present\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             cloud_env_vars_set,
             has_gcp ? "true" : "false",
             has_aws ? "true" : "false",
             has_az ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1087.004 cloud account boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1087_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "cloud_account_discovery", "t1087-004-cloudid-audit", ctx->telemetry_json);
}

static int probe_t1087_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1087_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1087_004 = {
    .plugin_id           = "plugin-mitre-t1087-004-cloud-account-discovery",
    .name                = "Cloud Account CLI Profile Discovery Probe",
    .technique_id        = "T1087.004",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe auditing AWS, Azure, and GCP CLI configuration profile permissions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1087_004_pre_check,
    .execute             = probe_t1087_004_execute,
    .gather_evidence     = probe_t1087_004_gather_evidence,
    .cleanup             = probe_t1087_004_cleanup,
    .verify_zero_residue = probe_t1087_004_verify_zero_residue,
};
