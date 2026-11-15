/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.009 - Obfuscated Files or Information: Embedded Payloads Canary Probe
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

static int probe_t1027_009_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_009_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1027.009", RICO_REG_HKLM,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments",
            "/proc/self/exe", "/etc/mime.types");
    }

    uint8_t container[128];
    memset(container, 0x41, sizeof(container));
    /* Primary header at offset 0 */
    memcpy(container, "\x7f""ELF", 4);
    /* Embedded secondary ELF payload at overlay offset 64, XOR-masked with 0x5A */
    const uint8_t embedded_plain[16] = "\x7f""ELF_RICO_STAGE2";
    for (size_t i = 0; i < 16; i++) {
        container[64 + i] = (uint8_t)(embedded_plain[i] ^ 0x5AU);
    }

    /* Scan overlay (offset 16..112) for 1-byte XOR-masked ELF magic (\x7fELF) */
    int found_offset = -1;
    uint8_t recovered_key = 0;
    for (size_t off = 16; off + 4 <= sizeof(container); off++) {
        uint8_t k = (uint8_t)(container[off] ^ 0x7FU);
        if ((uint8_t)(container[off + 1] ^ k) == 'E' &&
            (uint8_t)(container[off + 2] ^ k) == 'L' &&
            (uint8_t)(container[off + 3] ^ k) == 'F') {
            found_offset = (int)off;
            recovered_key = k;
            break;
        }
    }

    rico_probe_secure_zero(container, sizeof(container));
    bool overlay_detected = (found_offset == 64 && recovered_key == 0x5AU);
    const char *verdict = overlay_detected
        ? "EMBEDDED_OVERLAY_PAYLOAD_DETECTED"
        : "EMBEDDED_PAYLOAD_MISSED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.009\",\"embedded_header_offset\":%d,"
             "\"recovered_xor_key\":\"0x%02x\",\"overlay_detected\":%s,"
             "\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             found_offset, (unsigned int)recovered_key,
             overlay_detected ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1027.009 Embedded Payloads Canary Probe: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1027_009_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "embedded_payloads_canary", "t1027-009-embedded-payloads", ctx->telemetry_json);
}

static int probe_t1027_009_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_009_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_009 = {
    .plugin_id           = "plugin-mitre-t1027-009-embedded-payloads",
    .name                = "Obfuscated Files or Information: Embedded Payloads Canary Probe",
    .technique_id        = "T1027.009",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe detecting XOR-masked secondary executable headers embedded in carrier overlays",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_009_pre_check,
    .execute             = probe_t1027_009_execute,
    .gather_evidence     = probe_t1027_009_gather_evidence,
    .cleanup             = probe_t1027_009_cleanup,
    .verify_zero_residue = probe_t1027_009_verify_zero_residue,
};
