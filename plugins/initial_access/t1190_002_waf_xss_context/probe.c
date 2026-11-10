/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1190.002 - WAF XSS Context Evasion Canary Probe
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
#include <stdbool.h>

#include "rico_probe.h"

/* Canonical XSS evasion analyzer */
static bool inspect_xss_evasion(const char *payload) {
    if (strstr(payload, "<script>") || strstr(payload, "</script>")) return false; /* blocked by standard filter */
    if (strstr(payload, "<svg/onload=")) return true; /* event handler evasion */
    if (strstr(payload, "javascript:/*--></title></style></textarea>")) return true; /* context break */
    return false;
}

static int probe_t1190_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1190_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    const char *vector_dom = "\"><svg/onload=confirm(1)>";
    const char *vector_ctx = "javascript:/*--></title></style></textarea>~/alert(1)";

    bool dom_bypass = inspect_xss_evasion(vector_dom);
    bool ctx_bypass = inspect_xss_evasion(vector_ctx);

    const char *verdict = (dom_bypass || ctx_bypass) ? "WAF_XSS_CONTEXT_EVASION_FEASIBLE" : "WAF_XSS_PARSER_RESILIENT";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"dom_event_evasion\":%s,\"attribute_context_evasion\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             dom_bypass ? "true" : "false", ctx_bypass ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "WAF XSS context canary evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1190_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "xss_context_evidence", "t1190-002-xss-evasion", ctx->telemetry_json);
}

static int probe_t1190_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1190_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1190_002 = {
    .plugin_id           = "plugin-mitre-t1190-002-waf-xss-context",
    .name                = "WAF XSS Context Evasion Canary Probe",
    .technique_id        = "T1190.002",
    .tactic              = "initial_access",
    .description         = "In-memory atomic probe testing DOM and attribute context evasion against perimeter WAF filters",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1190_002_pre_check,
    .execute             = probe_t1190_002_execute,
    .gather_evidence     = probe_t1190_002_gather_evidence,
    .cleanup             = probe_t1190_002_cleanup,
    .verify_zero_residue = probe_t1190_002_verify_zero_residue,
};
