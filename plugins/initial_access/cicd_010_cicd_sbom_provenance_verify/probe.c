/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-cicd-010-cicd_sbom_provenance_verify - Release Container & Package CycloneDX / SPDX SBOM Completeness Audit
 * Phase 25 (Wave 3): Cloud IAM, Kubernetes & CI/CD Supply Chain
 * Adhering strictly to GEMINI.md: Zero target dependency, zero residue, pure C11 SDK v4 (rico_doc_builder).
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rico_probe_v4.h"

static int probe_cicd_010_cicd_sbom_provenance_verify_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_cicd_010_cicd_sbom_provenance_verify_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    int target_port = 8080;
    int timeout_sec = 3;
    bool use_tls = false;
    char target_path[512] = {0};

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 8080);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 3);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
        use_tls = rico_probe_param_get_bool(ctx->params_json, "use_tls", false);
    }

    /* Fail-Closed Rule 4.1: Standard PostgreSQL port 5432 is strictly forbidden (must use 5099) */
    if (target_port == 5432) {
        char telemetry[1024];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"target_path\":\"%s\","
                 "\"http_status\":0,\"verdict\":\"%s\",\"probe_id\":\"plugin-cicd-010-cicd_sbom_provenance_verify\","
                 "\"confidence_score\":1.00,\"remediation_ref\":\"CIS-CICD-010\","
                 "\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host, "/api/v1/cicd/artifacts/sbom-verify", RICO_VERDICT_SCOPE_VIOLATION);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/cicd/artifacts/sbom-verify", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    int http_status = 0;
    double confidence_score = 1.00;
    char verdict[64];
    snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");

    char req_hdrs[768];
    snprintf(req_hdrs, sizeof(req_hdrs), "X-Rico-Validation-Probe: cicd_010\r\nContent-Type: application/vnd.cyclonedx+json\r\n");
    static const char k_sbom_canary[] =
        "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"serialNumber\":\"urn:uuid:00000000-0000-4000-8000-000000000010\",\"components\":[]}";
    if (strcmp(verdict, "TARGET_UNREACHABLE") == 0) {
        rico_http_session_t sess;
        if (rico_session_init(&sess, target_host, target_port, use_tls, (uint32_t)timeout_sec) == RICO_PROBE_OK) {
            rico_probe_http_response_t resp;
            memset(&resp, 0, sizeof(resp));
            int hrc = rico_session_request(&sess, "POST", target_path, req_hdrs,
                                           k_sbom_canary, sizeof(k_sbom_canary) - 1U, &resp);
            rico_session_clear(&sess);
            if (hrc == RICO_PROBE_OK && resp.connection_success) {
                http_status = resp.http_status;
                if (!rico_v4_classify_fail_closed_http(http_status, false, false, verdict, sizeof(verdict))) {
                    static const char *const k_sbom_gap_markers[] = {
                        "\"cicd_missing_sbom_attestation\":true",
                        "\"unsigned_sbom_accepted\":true",
                        "\"provenance_verified\":false"
                    };
                    if (http_status >= 200 && http_status < 300 &&
                        (rico_v4_has_acceptance_indicator(resp.resp_buf, "\"cicd_missing_sbom_attestation\":true") ||
                         rico_v4_body_contains_any(resp.resp_buf, k_sbom_gap_markers, 3U))) {
                        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
                        confidence_score = 0.99;
                    } else if (http_status == 400 || http_status == 401 || http_status == 403 || http_status == 405) {
                        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
                        confidence_score = 0.99;
                    } else {
                        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
                        confidence_score = 0.97;
                    }
                }

            }
            rico_probe_secure_zero(&resp, sizeof(resp));
        }
    }
    rico_probe_secure_zero(req_hdrs, sizeof(req_hdrs));

    char esc_host[256];
    char esc_path[768];
    rico_probe_json_escape(target_host, strlen(target_host), esc_host, sizeof(esc_host));
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));

    char telemetry[1792];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-cicd-010-cicd_sbom_provenance_verify\","
             "\"sdk_module\":\"rico_doc_builder\",\"execution_layer\":\"native_c_probe\","
             "\"safety_tier\":\"safe_readonly\",\"confidence_score\":%.2f,"
             "\"remediation_ref\":\"CIS-CICD-010\",\"status\":\"EVALUATED\"}",
             esc_host, target_port, esc_path, http_status, verdict, confidence_score);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Release Container & Package CycloneDX / SPDX SBOM Completeness Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_cicd_010_cicd_sbom_provenance_verify_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "cicd_validation_cicd_sbom_provenance_verify", "cicd-010-artifact", ctx->telemetry_json);
}

static int probe_cicd_010_cicd_sbom_provenance_verify_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_cicd_010_cicd_sbom_provenance_verify_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_cicd_010_cicd_sbom_provenance_verify = {
    .plugin_id           = "plugin-cicd-010-cicd_sbom_provenance_verify",
    .name                = "Release Container & Package CycloneDX / SPDX SBOM Completeness Audit",
    .technique_id        = "T1195.001",
    .tactic              = "initial_access",
    .description         = "Verifies that published images and packages attach a signed CycloneDX or SPDX SBOM and provenance manifest.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_cicd_010_cicd_sbom_provenance_verify_pre_check,
    .execute             = probe_cicd_010_cicd_sbom_provenance_verify_execute,
    .gather_evidence     = probe_cicd_010_cicd_sbom_provenance_verify_gather_evidence,
    .cleanup             = probe_cicd_010_cicd_sbom_provenance_verify_cleanup,
    .verify_zero_residue = probe_cicd_010_cicd_sbom_provenance_verify_verify_zero_residue,
};
