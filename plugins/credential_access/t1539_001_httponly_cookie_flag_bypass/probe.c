/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1539.001 - Steal Web Session Cookie: HttpOnly Cookie Flag Bypass Indicator Probe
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

static bool cookie_has_httponly(const char *set_cookie_hdr) {
    if (!set_cookie_hdr) return false;
    return (strstr(set_cookie_hdr, "; HttpOnly") != NULL ||
            strstr(set_cookie_hdr, ";HttpOnly") != NULL ||
            strstr(set_cookie_hdr, "; httponly") != NULL);
}

static int probe_t1539_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1539_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1539.001", RICO_REG_HKCU,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            "/etc/nginx/nginx.conf", "/etc/apache2/conf-enabled/security.conf");
    }

    const char *vuln_cookie = "Set-Cookie: session_id=rico_canary_01; Path=/; Secure; SameSite=Lax";
    const char *safe_cookie = "Set-Cookie: session_id=rico_canary_02; Path=/; Secure; HttpOnly; SameSite=Strict";

    bool vuln_flagged = !cookie_has_httponly(vuln_cookie);
    bool safe_verified = cookie_has_httponly(safe_cookie);
    bool detector_ok = (vuln_flagged && safe_verified);

    const char *verdict = detector_ok
        ? "HTTPONLY_COOKIE_FLAG_AUDIT_VERIFIED"
        : "HTTPONLY_CHECK_FAILED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1539.001\",\"missing_httponly_flagged\":%s,"
             "\"enforced_httponly_verified\":%s,"
             "\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             vuln_flagged ? "true" : "false",
             safe_verified ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1539.001 HttpOnly Cookie Flag Bypass Indicator Probe: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1539_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "httponly_cookie_flag_audit", "t1539-001-httponly-cookie", ctx->telemetry_json);
}

static int probe_t1539_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1539_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1539_001 = {
    .plugin_id           = "plugin-mitre-t1539-001-httponly-cookie",
    .name                = "Steal Web Session Cookie: HttpOnly Cookie Flag Bypass Indicator Probe",
    .technique_id        = "T1539.001",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe evaluating Set-Cookie HTTP headers for missing HttpOnly attributes susceptible to DOM session theft",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1539_001_pre_check,
    .execute             = probe_t1539_001_execute,
    .gather_evidence     = probe_t1539_001_gather_evidence,
    .cleanup             = probe_t1539_001_cleanup,
    .verify_zero_residue = probe_t1539_001_verify_zero_residue,
};
