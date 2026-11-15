/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.003 - Obfuscated Files or Information: Steganography Canary Probe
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

static int probe_t1027_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1027.003", RICO_REG_HKCU,
            "Control Panel\\Desktop",
            "/etc/mime.types", "/usr/share/pixmaps");
    }

    const uint8_t secret[8] = { 'R', 'I', 'C', 'O', '_', 'S', 'T', 'G' };
    uint8_t carrier_orig[64];
    uint8_t carrier_stego[64];
    uint8_t extracted[8];
    memset(extracted, 0, sizeof(extracted));

    for (size_t i = 0; i < sizeof(carrier_orig); i++) {
        carrier_orig[i] = (uint8_t)(120U + (i & 0x1FU));
        carrier_stego[i] = carrier_orig[i];
    }

    /* Embed 8-byte secret into LSB of 64 carrier subpixels */
    for (size_t byte_idx = 0; byte_idx < 8; byte_idx++) {
        for (size_t bit_idx = 0; bit_idx < 8; bit_idx++) {
            uint8_t bit = (uint8_t)((secret[byte_idx] >> (7U - bit_idx)) & 1U);
            size_t pos = byte_idx * 8U + bit_idx;
            carrier_stego[pos] = (uint8_t)((carrier_stego[pos] & 0xFEU) | bit);
        }
    }

    /* Extract 8-byte secret from LSBs and verify max amplitude delta <= 1 */
    uint8_t max_delta = 0;
    for (size_t byte_idx = 0; byte_idx < 8; byte_idx++) {
        uint8_t val = 0;
        for (size_t bit_idx = 0; bit_idx < 8; bit_idx++) {
            size_t pos = byte_idx * 8U + bit_idx;
            uint8_t d = (carrier_stego[pos] > carrier_orig[pos])
                ? (uint8_t)(carrier_stego[pos] - carrier_orig[pos])
                : (uint8_t)(carrier_orig[pos] - carrier_stego[pos]);
            if (d > max_delta) max_delta = d;
            val = (uint8_t)((val << 1U) | (carrier_stego[pos] & 1U));
        }
        extracted[byte_idx] = val;
    }

    bool roundtrip_ok = (memcmp(secret, extracted, sizeof(secret)) == 0 && max_delta <= 1U);
    rico_probe_secure_zero(carrier_orig, sizeof(carrier_orig));
    rico_probe_secure_zero(carrier_stego, sizeof(carrier_stego));
    rico_probe_secure_zero(extracted, sizeof(extracted));

    const char *verdict = roundtrip_ok
        ? "LSB_STEGANOGRAPHY_ROUNDTRIP_VERIFIED"
        : "LSB_STEGANOGRAPHY_FAILED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.003\",\"carrier_subpixels\":64,\"payload_bits\":64,"
             "\"max_channel_delta\":%u,\"roundtrip_verified\":%s,"
             "\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             (unsigned int)max_delta,
             roundtrip_ok ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1027.003 Steganography Canary Probe: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1027_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "lsb_steganography_canary", "t1027-003-steganography", ctx->telemetry_json);
}

static int probe_t1027_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_003 = {
    .plugin_id           = "plugin-mitre-t1027-003-steganography",
    .name                = "Obfuscated Files or Information: Steganography Canary Probe",
    .technique_id        = "T1027.003",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe executing 24-bit RGB Least Significant Bit (LSB) steganography encode/decode roundtrip verification",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_003_pre_check,
    .execute             = probe_t1027_003_execute,
    .gather_evidence     = probe_t1027_003_gather_evidence,
    .cleanup             = probe_t1027_003_cleanup,
    .verify_zero_residue = probe_t1027_003_verify_zero_residue,
};
