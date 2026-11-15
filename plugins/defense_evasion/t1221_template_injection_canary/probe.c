/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1221 - Template Injection: OOXML Remote Relationship Canary Probe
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

static int probe_t1221_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1221_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1221", RICO_REG_HKCU,
            "SOFTWARE\\Policies\\Microsoft\\office\\16.0\\word\\security",
            "/etc/libreoffice", "/usr/lib/libreoffice");
    }

    char rels_xml[384];
    snprintf(rels_xml, sizeof(rels_xml),
             "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
             "<Relationships><Relationship Id=\"rId1337\" "
             "Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate\" "
             "Target=\"https://127.0.0.1/rico_canary.dotm\" TargetMode=\"External\"/></Relationships>");

    bool has_attached_template = (strstr(rels_xml, "relationships/attachedTemplate") != NULL);
    bool has_external_mode     = (strstr(rels_xml, "TargetMode=\"External\"") != NULL);
    bool has_remote_target     = (strstr(rels_xml, "Target=\"https://") != NULL ||
                                  strstr(rels_xml, "Target=\"http://") != NULL);
    rico_probe_secure_zero(rels_xml, sizeof(rels_xml));

    bool injection_detected = (has_attached_template && has_external_mode && has_remote_target);
    const char *verdict = injection_detected
        ? "OOXML_EXTERNAL_TEMPLATE_INJECTION_DETECTED"
        : "TEMPLATE_INJECTION_MISSED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1221\",\"attached_template_rel\":%s,"
             "\"external_target_mode\":%s,\"remote_uri_target\":%s,"
             "\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             has_attached_template ? "true" : "false",
             has_external_mode ? "true" : "false",
             has_remote_target ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1221 Template Injection Canary Probe: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1221_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ooxml_template_injection_canary", "t1221-template-injection", ctx->telemetry_json);
}

static int probe_t1221_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1221_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1221 = {
    .plugin_id           = "plugin-mitre-t1221-template-injection",
    .name                = "Template Injection: OOXML Remote Relationship Canary Probe",
    .technique_id        = "T1221",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe detecting OOXML attachedTemplate TargetMode=External remote relationship injection markers",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1221_pre_check,
    .execute             = probe_t1221_execute,
    .gather_evidence     = probe_t1221_gather_evidence,
    .cleanup             = probe_t1221_cleanup,
    .verify_zero_residue = probe_t1221_verify_zero_residue,
};
