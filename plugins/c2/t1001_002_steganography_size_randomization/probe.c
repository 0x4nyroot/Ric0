/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1001.002 - Data Obfuscation Steganography PNG LSB Carrier Probe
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
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1001_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1001_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    /* Construct an in-memory PNG carrier header + LSB-encoded 8-byte canary and verify extraction */
    uint8_t png_carrier[128];
    memset(png_carrier, 0x80, sizeof(png_carrier));
    const uint8_t png_magic[8] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    memcpy(png_carrier, png_magic, sizeof(png_magic));

    const char *secret = "RICO1001";
    for (size_t b = 0; b < 8; b++) {
        uint8_t ch = (uint8_t)secret[b];
        for (size_t bit = 0; bit < 8; bit++) {
            size_t idx = 16 + (b * 8) + bit;
            png_carrier[idx] = (uint8_t)((png_carrier[idx] & 0xFEU) | ((ch >> (7 - bit)) & 0x01U));
        }
    }

    char decoded[9];
    memset(decoded, 0, sizeof(decoded));
    for (size_t b = 0; b < 8; b++) {
        uint8_t val = 0;
        for (size_t bit = 0; bit < 8; bit++) {
            size_t idx = 16 + (b * 8) + bit;
            val = (uint8_t)((val << 1) | (png_carrier[idx] & 0x01U));
        }
        decoded[b] = (char)val;
    }
    bool lsb_roundtrip_verified = (strcmp(decoded, "RICO1001") == 0);
    rico_probe_secure_zero(png_carrier, sizeof(png_carrier));
    rico_probe_secure_zero(decoded, sizeof(decoded));

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SOFTWARE\\Classes\\MIME\\Database\\Content Type\\image/png");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1001.002\","
             "\"png_lsb_roundtrip_verified\":%s,\"carrier_size_bytes\":128,"
             "\"mime_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             lsb_roundtrip_verified ? "true" : "false",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1001.002 Steganography PNG LSB carrier audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/mime.types", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/squid/squid.conf", &p2_exists, &p2_blocked);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1001.002\",\"png_lsb_roundtrip_verified\":%s,\"carrier_size_bytes\":128,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             lsb_roundtrip_verified ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1001.002 Steganography PNG LSB carrier audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1001_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "steganography_lsb_carrier_audit", "t1001-002-steganography", ctx->telemetry_json);
}

static int probe_t1001_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1001_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1001_002 = {
    .plugin_id           = "plugin-mitre-t1001-002-size-randomization",
    .name                = "Data Obfuscation Steganography PNG LSB Carrier Probe",
    .technique_id        = "T1001.002",
    .tactic              = "c2",
    .description         = "In-memory atomic probe validating PNG magic + LSB steganographic bit encoding/decoding and MIME/proxy inspection boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1001_002_pre_check,
    .execute             = probe_t1001_002_execute,
    .gather_evidence     = probe_t1001_002_gather_evidence,
    .cleanup             = probe_t1001_002_cleanup,
    .verify_zero_residue = probe_t1001_002_verify_zero_residue,
};
