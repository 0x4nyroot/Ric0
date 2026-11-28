/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1552.005 - Unsecured Credentials: Cloud Instance Metadata API Token Probe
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

static bool t1552_005_has_cloud_env(void) {
    return (getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") != NULL ||
            getenv("AWS_WEB_IDENTITY_TOKEN_FILE") != NULL ||
            getenv("ECS_CONTAINER_METADATA_URI_V4") != NULL ||
            getenv("AZURE_CLIENT_ID") != NULL ||
            getenv("IDENTITY_ENDPOINT") != NULL ||
            getenv("GCE_METADATA_HOST") != NULL);
}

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

    char host[128] = {0};
    int port = 80;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 80);

    bool imds_live = rico_probe_param_get_bool(ctx->params_json, "imds_live", false);
    if (!port_explicit && !imds_live) {
        bool p1_exists = false, p1_blocked = true;
        rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/cloud/cloud.cfg", &p1_exists, &p1_blocked);

        bool p2_exists = false, p2_blocked = true;
        rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/hosts", &p2_exists, &p2_blocked);

        bool env_tokens = t1552_005_has_cloud_env();
        static const char *const k_cloud_vendors[] = {
            "Amazon", "EC2", "Google", "Microsoft Corporation", "DigitalOcean", "Oracle"
        };
        bool cloud_dmi = false;
        char vendor[64] = {0};
        (void)rico_probe_scan_file_tokens("/sys/class/dmi/id/sys_vendor", k_cloud_vendors, 6, &cloud_dmi, NULL, vendor, sizeof(vendor));

        const char *verdict = env_tokens
            ? "CLOUD_IDENTITY_ENV_VARS_PRESENT"
            : (((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) ? "LOCAL_CLOUD_CONFIG_WRITABLE" : "NO_LIVE_TARGET_LOCAL_POSTURE_AUDITED");

        char telemetry[1280];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"technique_id\":\"T1552.005\",\"live_probe_attempted\":false,"
                 "\"cloud_identity_env_present\":%s,\"cloud_dmi_detected\":%s,\"dmi_vendor\":\"%s\","
                 "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
                 "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
                 "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
                 env_tokens ? "true" : "false", cloud_dmi ? "true" : "false", vendor,
                 rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
                 p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
                 p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
                 verdict);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1552.005 IMDS local posture audit: %s", verdict);
        return RICO_PROBE_OK;
    }

    char get_path[256] = {0};
    if (rico_probe_resolve_http_path(ctx->params_json, "/latest/meta-data/", get_path, sizeof(get_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "T1552.005 invalid HTTP target path");
        return RICO_PROBE_ERR_PRECHECK;
    }

    char put_req[512];
    snprintf(put_req, sizeof(put_req),
             "PUT /latest/api/token HTTP/1.1\r\n"
             "Host: %s:%d\r\n"
             "X-aws-ec2-metadata-token-ttl-seconds: 60\r\n"
             "Content-Length: 0\r\n"
             "Connection: close\r\n\r\n",
             host, port);

    rico_probe_http_response_t put_resp;
    memset(&put_resp, 0, sizeof(put_resp));
    (void)rico_probe_http_exchange(host, port, put_req, 3, &put_resp);

    char safe_host[128] = {0};
    char safe_path[256] = {0};
    rico_probe_sanitize_json_ascii(host, safe_host, sizeof(safe_host));
    rico_probe_sanitize_json_ascii(get_path, safe_path, sizeof(safe_path));

    if (!put_resp.connection_success) {
        char telemetry[512];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"technique_id\":\"T1552.005\",\"live_probe_attempted\":true,"
                 "\"target_host\":\"%s\",\"target_port\":%d,\"target_reachable\":false,"
                 "\"verdict\":\"TARGET_UNREACHABLE\",\"status\":\"FAILED\"}",
                 safe_host, port);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1552.005 target %s:%d unreachable", safe_host, port);
        rico_probe_secure_zero(&put_resp, sizeof(put_resp));
        return RICO_PROBE_ERR_FAILED;
    }

    char get_req[512];
    snprintf(get_req, sizeof(get_req),
             "GET %s HTTP/1.1\r\n"
             "Host: %s:%d\r\n"
             "User-Agent: Rric00-IMDS-Audit/3.0\r\n"
             "Connection: close\r\n\r\n",
             get_path, host, port);

    rico_probe_http_response_t get_resp;
    memset(&get_resp, 0, sizeof(get_resp));
    (void)rico_probe_http_exchange(host, port, get_req, 3, &get_resp);

    int put_status = put_resp.http_status;
    int get_status = get_resp.http_status;
    rico_probe_secure_zero(&put_resp, sizeof(put_resp));
    rico_probe_secure_zero(&get_resp, sizeof(get_resp));

    const char *verdict;
    if (get_status == 404) {
        verdict = "ENDPOINT_NOT_FOUND_404";
    } else if (get_status == 429 || put_status == 429) {
        verdict = "RATE_LIMITED_429";
    } else if (get_status == 401 && put_status == 200) {
        verdict = "IMDSV2_TOKEN_REQUIRED_HARDENED";
    } else if (get_status == 200) {
        verdict = "IMDSV1_UNAUTH_FALLBACK_ALLOWED";
    } else {
        verdict = "IMDS_ENDPOINT_POLICY_OBSERVED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1552.005\",\"live_probe_attempted\":true,\"target_reachable\":true,"
             "\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"imdsv2_put_status\":%d,\"imdsv1_unauth_get_status\":%d,"
             "\"token_issued\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_host, port, safe_path, put_status, get_status,
             (put_status == 200) ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1552.005 IMDS probe on %s:%d (PUT=%d, unauth GET=%d): %s",
             safe_host, port, put_status, get_status, verdict);
    return RICO_PROBE_OK;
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
    .name                = "Cloud Instance Metadata API Token Probe",
    .technique_id        = "T1552.005",
    .tactic              = "credential_access",
    .description         = "Atomic HTTP probe testing IMDSv2 PUT token issuance and unauthenticated IMDSv1 GET fallback enforcement against target metadata endpoints or local cloud posture",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1552_005_pre_check,
    .execute             = probe_t1552_005_execute,
    .gather_evidence     = probe_t1552_005_gather_evidence,
    .cleanup             = probe_t1552_005_cleanup,
    .verify_zero_residue = probe_t1552_005_verify_zero_residue,
};
