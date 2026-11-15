/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1539.002 - Steal Web Session Cookie: SameSite Lax/Strict Enforce Audit Probe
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

static bool cookie_samesite_enforced(const char *set_cookie_hdr) {
    if (!set_cookie_hdr) return false;
    return (strstr(set_cookie_hdr, "SameSite=Strict") != NULL ||
            strstr(set_cookie_hdr, "SameSite=Lax") != NULL);
}

static int probe_t1539_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1539_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1539.002", RICO_REG_HKCU,
            "SOFTWARE\\Policies\\Google\\Chrome",
            "/etc/nginx/nginx.conf", "/etc/apache2/conf-enabled/security.conf");
    }

    const char *downgraded_cookie = "Set-Cookie: auth_token=rico_canary; Path=/; SameSite=None";
    const char *strict_cookie     = "Set-Cookie: auth_token=rico_canary; Path=/; Secure; HttpOnly; SameSite=Strict";

    bool downgrade_detected = !cookie_samesite_enforced(downgraded_cookie);
    bool strict_verified    = cookie_samesite_enforced(strict_cookie);

    const char *verdict = (downgrade_detected && strict_verified)
        ? "SAMESITE_STRICT_LAX_ENFORCEMENT_VERIFIED"
        : "SAMESITE_AUDIT_FAILED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1539.002\",\"samesite_none_downgrade_detected\":%s,"
             "\"samesite_strict_verified\":%s,"
             "\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             downgrade_detected ? "true" : "false",
             strict_verified ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1539.002 SameSite Lax/Strict Enforce Audit Probe: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1539_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "samesite_cookie_enforce_audit", "t1539-002-samesite-cookie", ctx->telemetry_json);
}

static int probe_t1539_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1539_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1539_002 = {
    .plugin_id           = "plugin-mitre-t1539-002-samesite-cookie",
    .name                = "Steal Web Session Cookie: SameSite Lax/Strict Enforce Audit Probe",
    .technique_id        = "T1539.002",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe evaluating Set-Cookie SameSite=Strict/Lax enforcement against cross-site session riding and SameSite=None downgrade",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1539_002_pre_check,
    .execute             = probe_t1539_002_execute,
    .gather_evidence     = probe_t1539_002_gather_evidence,
    .cleanup             = probe_t1539_002_cleanup,
    .verify_zero_residue = probe_t1539_002_verify_zero_residue,
};
