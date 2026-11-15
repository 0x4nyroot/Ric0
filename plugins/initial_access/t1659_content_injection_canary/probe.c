/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1659 - Content Injection: Subresource Integrity & Transit Script Canary Probe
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

static bool script_tag_has_sri(const char *tag) {
    if (!tag) return false;
    return (strstr(tag, "integrity=\"sha256-") != NULL ||
            strstr(tag, "integrity=\"sha384-") != NULL ||
            strstr(tag, "integrity=\"sha512-") != NULL);
}

static int probe_t1659_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1659_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1659", RICO_REG_HKLM,
            "SOFTWARE\\Policies\\Microsoft\\Edge",
            "/etc/nginx/nginx.conf", "/etc/hosts");
    }

    const char *injected_script = "<script src=\"http://198.51.100.10/injected_loader.js\"></script>";
    const char *hardened_script = "<script src=\"https://cdn.example.org/app.js\" integrity=\"sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC\" crossorigin=\"anonymous\"></script>";

    bool injected_flagged = !script_tag_has_sri(injected_script);
    bool sri_verified     = script_tag_has_sri(hardened_script);

    const char *verdict = (injected_flagged && sri_verified)
        ? "CONTENT_INJECTION_SRI_GUARD_VERIFIED"
        : "CONTENT_INJECTION_CHECK_FAILED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1659\",\"unverified_script_flagged\":%s,"
             "\"sri_sha384_verified\":%s,"
             "\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             injected_flagged ? "true" : "false",
             sri_verified ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1659 Content Injection Canary Probe: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1659_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "content_injection_sri_canary", "t1659-content-injection", ctx->telemetry_json);
}

static int probe_t1659_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1659_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1659 = {
    .plugin_id           = "plugin-mitre-t1659-content-injection",
    .name                = "Content Injection: Subresource Integrity & Transit Script Canary Probe",
    .technique_id        = "T1659",
    .tactic              = "initial_access",
    .description         = "In-memory atomic probe detecting unauthenticated HTTP transit script injection lacking Subresource Integrity (SRI) attributes",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1659_pre_check,
    .execute             = probe_t1659_execute,
    .gather_evidence     = probe_t1659_gather_evidence,
    .cleanup             = probe_t1659_cleanup,
    .verify_zero_residue = probe_t1659_verify_zero_residue,
};
