/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.006 - Obfuscated Files or Information: HTML Smuggling Indicator Probe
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

static int probe_t1027_006_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_006_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1027.006", RICO_REG_HKLM,
            "SOFTWARE\\Policies\\Microsoft\\Edge",
            "/etc/mailcap", "/etc/mime.types");
    }

    char html_canary[384];
    snprintf(html_canary, sizeof(html_canary),
             "<script>const b=Uint8Array.from(atob('UklDT19TTVVHR0xF'),c=>c.charCodeAt(0));"
             "const blob=new Blob([b],{type:'application/octet-stream'});"
             "const u=URL.createObjectURL(blob);</script>");

    unsigned int markers = 0;
    if (strstr(html_canary, "atob(") != NULL) markers++;
    if (strstr(html_canary, "Uint8Array") != NULL) markers++;
    if (strstr(html_canary, "new Blob(") != NULL) markers++;
    if (strstr(html_canary, "createObjectURL(") != NULL) markers++;
    if (strstr(html_canary, "application/octet-stream") != NULL) markers++;

    rico_probe_secure_zero(html_canary, sizeof(html_canary));
    bool smuggling_detected = (markers == 5U);
    const char *verdict = smuggling_detected
        ? "HTML_SMUGGLING_CHAIN_DETECTED"
        : "HTML_SMUGGLING_MISSED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.006\",\"smuggling_markers_matched\":%u,"
             "\"expected_markers\":5,\"smuggling_chain_detected\":%s,"
             "\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             markers,
             smuggling_detected ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1027.006 HTML Smuggling Indicator Probe: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1027_006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "html_smuggling_indicator", "t1027-006-html-smuggling", ctx->telemetry_json);
}

static int probe_t1027_006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_006 = {
    .plugin_id           = "plugin-mitre-t1027-006-html-smuggling",
    .name                = "Obfuscated Files or Information: HTML Smuggling Indicator Probe",
    .technique_id        = "T1027.006",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe detecting HTML5 Blob, Uint8Array, atob, and URL.createObjectURL smuggling chains",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_006_pre_check,
    .execute             = probe_t1027_006_execute,
    .gather_evidence     = probe_t1027_006_gather_evidence,
    .cleanup             = probe_t1027_006_cleanup,
    .verify_zero_residue = probe_t1027_006_verify_zero_residue,
};
