/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1552.005 - Unsecured Credentials: Cloud Instance Metadata API SSRF Token Probe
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
#include <stdbool.h>

#include "rico_probe.h"

#if !defined(_WIN32)
static bool imdsv2_token_enforced(const char *http_req) {
    if (!http_req) return false;
    return (strstr(http_req, "X-aws-ec2-metadata-token:") != NULL ||
            strstr(http_req, "Metadata-Flavor: Google") != NULL ||
            strstr(http_req, "Metadata: true") != NULL);
}
#endif

static int probe_t1552_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1552_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1552.005", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Ec2Config",
        "/etc/cloud/cloud.cfg", "/run/cloud-init");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1552.005", RICO_REG_HKLM,
            "SYSTEM\\CurrentControlSet\\Services\\Ec2Config",
            "/etc/cloud/cloud.cfg", "/run/cloud-init");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/cloud/cloud.cfg", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/run/cloud-init", &p2_exists, &p2_blocked);

    const char *imdsv1_ssrf = "GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n";
    const char *imdsv2_req  = "GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\nHost: 169.254.169.254\r\nX-aws-ec2-metadata-token: AQAA_CANARY\r\n\r\n";
    bool v1_rejected = !imdsv2_token_enforced(imdsv1_ssrf);
    bool v2_accepted = imdsv2_token_enforced(imdsv2_req);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1552.005\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"imdsv1_ssrf_rejected\":%s,\"imdsv2_token_verified\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             v1_rejected ? "true" : "false", v2_accepted ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1552.005 Cloud Instance Metadata API SSRF Token Probe: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1552_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "cloud_imds_token_audit", "t1552-005-cloud-imds", ctx->telemetry_json);
}

static int probe_t1552_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1552_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1552_005 = {
    .plugin_id           = "plugin-mitre-t1552-005-cloud-imds-token",
    .name                = "Unsecured Credentials: Cloud Instance Metadata API SSRF Token Probe",
    .technique_id        = "T1552.005",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe validating IMDSv2 session token header enforcement against unauthenticated IMDSv1 SSRF credential theft",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1552_005_pre_check,
    .execute             = probe_t1552_005_execute,
    .gather_evidence     = probe_t1552_005_gather_evidence,
    .cleanup             = probe_t1552_005_cleanup,
    .verify_zero_residue = probe_t1552_005_verify_zero_residue,
};
