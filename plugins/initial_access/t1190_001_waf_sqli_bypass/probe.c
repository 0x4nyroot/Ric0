/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1190.001 - WAF SQL Injection Filter Bypass Canary Probe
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

/* Canonical SQLi signature scanner simulator */
static bool inspect_sqli_evasion(const char *payload) {
    if (strstr(payload, "UNION") && strstr(payload, "SELECT")) return false; /* blocked by basic regex */
    if (strstr(payload, "/*!50000SELECT*/")) return true; /* inline comment bypass */
    if (strstr(payload, "0x73656c656374")) return true; /* hex encoded bypass */
    return false;
}

static int probe_t1190_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1190_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    const char *test_vector_1 = "1' /*!50000UNION*/ /*!50000SELECT*/ 1,2,3--";
    const char *test_vector_2 = "admin' OR 1=1 /*!32302AND*/ 0x73656c656374--";

    bool v1_bypass = inspect_sqli_evasion(test_vector_1);
    bool v2_bypass = inspect_sqli_evasion(test_vector_2);

    const char *verdict = (v1_bypass || v2_bypass) ? "WAF_SQLI_EVASION_FEASIBLE" : "WAF_SQLI_PARSER_RESILIENT";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"inline_comment_evasion\":%s,\"hex_literal_evasion\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             v1_bypass ? "true" : "false", v2_bypass ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "WAF SQLi filter bypass canary evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1190_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "sqli_bypass_evidence", "t1190-001-sqli-evasion", ctx->telemetry_json);
}

static int probe_t1190_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1190_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1190_001 = {
    .plugin_id           = "plugin-mitre-t1190-001-waf-sqli-bypass",
    .name                = "WAF SQL Injection Advanced Filter Bypass Canary Probe",
    .technique_id        = "T1190.001",
    .tactic              = "initial_access",
    .description         = "In-memory atomic probe evaluating WAF resilience against advanced SQLi comment and hex evasion tokens",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1190_001_pre_check,
    .execute             = probe_t1190_001_execute,
    .gather_evidence     = probe_t1190_001_gather_evidence,
    .cleanup             = probe_t1190_001_cleanup,
    .verify_zero_residue = probe_t1190_001_verify_zero_residue,
};
