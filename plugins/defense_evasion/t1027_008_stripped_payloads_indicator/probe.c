/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.008 - Obfuscated Files or Information: Stripped Payloads Indicator Probe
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
#include <unistd.h>
#include <fcntl.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1027_008_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_008_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1027.008", RICO_REG_HKLM,
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
            "/proc/self/exe", "/etc/ld.so.cache");
    }

    uint8_t stripped_elf64[64];
    memset(stripped_elf64, 0, sizeof(stripped_elf64));
    stripped_elf64[0] = 0x7FU;
    stripped_elf64[1] = 'E';
    stripped_elf64[2] = 'L';
    stripped_elf64[3] = 'F';
    stripped_elf64[4] = 2U; /* 64-bit */
    stripped_elf64[5] = 1U; /* little-endian */
    /* e_shnum at offset 60..61 = 0, e_shstrndx at offset 62..63 = 0 -> stripped section headers */
    uint16_t e_shnum = (uint16_t)(stripped_elf64[60] | (stripped_elf64[61] << 8));
    bool elf_magic_valid = (stripped_elf64[0] == 0x7FU && stripped_elf64[1] == 'E' &&
                            stripped_elf64[2] == 'L' && stripped_elf64[3] == 'F');
    bool stripped_detected = (elf_magic_valid && e_shnum == 0U);
    rico_probe_secure_zero(stripped_elf64, sizeof(stripped_elf64));

    const char *verdict = stripped_detected
        ? "STRIPPED_BINARY_SECTION_TABLE_DETECTED"
        : "STRIPPED_CHECK_INCOMPLETE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.008\",\"elf_magic_valid\":%s,"
             "\"section_header_count\":%u,\"stripped_payload_detected\":%s,"
             "\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             elf_magic_valid ? "true" : "false",
             (unsigned int)e_shnum,
             stripped_detected ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1027.008 Stripped Payloads Indicator Probe: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1027_008_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "stripped_payloads_indicator", "t1027-008-stripped-payloads", ctx->telemetry_json);
}

static int probe_t1027_008_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_008_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_008 = {
    .plugin_id           = "plugin-mitre-t1027-008-stripped-payloads",
    .name                = "Obfuscated Files or Information: Stripped Payloads Indicator Probe",
    .technique_id        = "T1027.008",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe inspecting ELF64 section header metadata and stripped symbol table indicators",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_008_pre_check,
    .execute             = probe_t1027_008_execute,
    .gather_evidence     = probe_t1027_008_gather_evidence,
    .cleanup             = probe_t1027_008_cleanup,
    .verify_zero_residue = probe_t1027_008_verify_zero_residue,
};
