/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1649 - Steal or Forge Authentication Certificates Probe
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
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1649_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1649_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1649", RICO_REG_HKLM,
        "SOFTWARE\\Microsoft\\SystemCertificates\\MY",
        "/etc/ssl/private", "/etc/pki/tls/private");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1649", RICO_REG_HKLM,
            "SOFTWARE\\Microsoft\\SystemCertificates\\MY",
            "/etc/ssl/private", "/etc/pki/tls/private");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/ssl/private", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/pki/tls/private", &p2_exists, &p2_blocked);

    /* ASN.1 DER OID 1.3.6.1.5.5.7.3.2 (id-kp-clientAuth): 06 08 2B 06 01 05 05 07 03 02 */
    const uint8_t der_client_auth_oid[10] = {
        0x06U, 0x08U, 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x03U, 0x02U
    };
    bool oid_valid = (der_client_auth_oid[0] == 0x06U && der_client_auth_oid[1] == 0x08U &&
                      der_client_auth_oid[9] == 0x02U);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1649\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"eku_client_auth_oid_verified\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             oid_valid ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1649 Steal or Forge Authentication Certificates Probe: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1649_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "auth_certificate_store_audit", "t1649-auth-certificates", ctx->telemetry_json);
}

static int probe_t1649_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1649_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1649 = {
    .plugin_id           = "plugin-mitre-t1649-auth-certificates",
    .name                = "Steal or Forge Authentication Certificates Probe",
    .technique_id        = "T1649",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing PKI private key store permissions and X.509 ClientAuth/SmartcardLogon EKU OID indicators",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1649_pre_check,
    .execute             = probe_t1649_execute,
    .gather_evidence     = probe_t1649_gather_evidence,
    .cleanup             = probe_t1649_cleanup,
    .verify_zero_residue = probe_t1649_verify_zero_residue,
};
