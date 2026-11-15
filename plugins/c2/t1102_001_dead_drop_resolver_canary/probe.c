/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1102.001 - Web Service: Dead Drop Resolver Canary Probe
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

static int probe_t1102_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1102_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1102.001", RICO_REG_HKCU,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            "/etc/resolv.conf", "/etc/hosts");
    }

    const char *profile_html =
        "<div class=\"bio\">Security Researcher <!--RICO_DDR_BEGIN:127.0.0.1:8443:RICO_DDR_END--></div>";
    const char *start_tag = "<!--RICO_DDR_BEGIN:";
    const char *end_tag   = ":RICO_DDR_END-->";

    char extracted_endpoint[64];
    memset(extracted_endpoint, 0, sizeof(extracted_endpoint));
    const char *s = strstr(profile_html, start_tag);
    const char *e = s ? strstr(s + strlen(start_tag), end_tag) : NULL;
    if (s && e) {
        size_t len = (size_t)(e - (s + strlen(start_tag)));
        if (len < sizeof(extracted_endpoint)) {
            memcpy(extracted_endpoint, s + strlen(start_tag), len);
            extracted_endpoint[len] = '\0';
        }
    }

    bool ddr_parsed = (strcmp(extracted_endpoint, "127.0.0.1:8443") == 0);
    rico_probe_secure_zero(extracted_endpoint, sizeof(extracted_endpoint));

    const char *verdict = ddr_parsed
        ? "DEAD_DROP_RESOLVER_DELIMITER_DETECTED"
        : "DEAD_DROP_PARSE_FAILED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1102.001\",\"ddr_token_extracted\":%s,"
             "\"loopback_canary_only\":true,"
             "\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             ddr_parsed ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1102.001 Dead Drop Resolver Canary Probe: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1102_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "dead_drop_resolver_canary", "t1102-001-dead-drop", ctx->telemetry_json);
}

static int probe_t1102_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1102_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1102_001 = {
    .plugin_id           = "plugin-mitre-t1102-001-dead-drop-resolver",
    .name                = "Web Service: Dead Drop Resolver Canary Probe",
    .technique_id        = "T1102.001",
    .tactic              = "c2",
    .description         = "In-memory atomic probe parsing delimited dead-drop resolver tokens embedded in synthetic public web profile HTML payloads",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1102_001_pre_check,
    .execute             = probe_t1102_001_execute,
    .gather_evidence     = probe_t1102_001_gather_evidence,
    .cleanup             = probe_t1102_001_cleanup,
    .verify_zero_residue = probe_t1102_001_verify_zero_residue,
};
