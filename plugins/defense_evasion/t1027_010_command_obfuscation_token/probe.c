/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.010 - Obfuscated Files or Information: Command Obfuscation Token Insertion Probe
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

static size_t normalize_obfuscated_command(const char *in, char *out, size_t out_cap, size_t *stripped_tokens) {
    size_t j = 0;
    size_t stripped = 0;
    if (!in || !out || out_cap == 0) return 0;
    for (size_t i = 0; in[i] != '\0' && j + 1 < out_cap; i++) {
        char c = in[i];
        if (c == '^' || c == '`' || c == '"' || c == '\'') {
            stripped++;
            continue;
        }
        out[j++] = c;
    }
    out[j] = '\0';
    if (stripped_tokens) *stripped_tokens = stripped;
    return j;
}

static int probe_t1027_010_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_010_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1027.010", RICO_REG_HKLM,
            "SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging",
            "/etc/bash.bashrc", "/etc/profile");
    }

    const char *obfuscated = "p^o\"\"w'e'r`s`h^e\"\"l'l' -N^oP\"\"rofile -E^nc";
    char normalized[128];
    size_t stripped_tokens = 0;
    (void)normalize_obfuscated_command(obfuscated, normalized, sizeof(normalized), &stripped_tokens);

    bool normalized_match = (strcmp(normalized, "powershell -NoProfile -Enc") == 0 && stripped_tokens == 16U);
    rico_probe_secure_zero(normalized, sizeof(normalized));

    const char *verdict = normalized_match
        ? "COMMAND_TOKEN_DEOBFUSCATION_VERIFIED"
        : "DEOBFUSCATION_MISMATCH";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.010\",\"stripped_obfuscation_tokens\":%zu,"
             "\"canonical_command_matched\":%s,"
             "\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             stripped_tokens,
             normalized_match ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1027.010 Command Obfuscation Token Insertion Probe: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1027_010_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "command_obfuscation_token_canary", "t1027-010-cmd-obfuscation", ctx->telemetry_json);
}

static int probe_t1027_010_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_010_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_010 = {
    .plugin_id           = "plugin-mitre-t1027-010-command-obfuscation",
    .name                = "Obfuscated Files or Information: Command Obfuscation Token Insertion Probe",
    .technique_id        = "T1027.010",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe normalizing caret, quote, and backtick token-inserted command strings for EDR command-line inspection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_010_pre_check,
    .execute             = probe_t1027_010_execute,
    .gather_evidence     = probe_t1027_010_gather_evidence,
    .cleanup             = probe_t1027_010_cleanup,
    .verify_zero_residue = probe_t1027_010_verify_zero_residue,
};
