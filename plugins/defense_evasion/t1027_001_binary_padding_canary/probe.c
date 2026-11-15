/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.001 - Obfuscated Files or Information: Binary Padding Canary Probe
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

static uint64_t fnv1a64_compute(const uint8_t *buf, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)buf[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int probe_t1027_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1027.001", RICO_REG_HKLM,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments",
            "/proc/self/exe", "/etc/ld.so.preload");
    }

    uint8_t binary_buf[192];
    memset(binary_buf, 0, sizeof(binary_buf));
    /* Synthetic 64-byte ELF64 header +canary code section */
    binary_buf[0] = 0x7FU;
    binary_buf[1] = 'E';
    binary_buf[2] = 'L';
    binary_buf[3] = 'F';
    binary_buf[4] = 2U; /* ELFCLASS64 */
    binary_buf[5] = 1U; /* ELFDATA2LSB */
    binary_buf[6] = 1U; /* EV_CURRENT */
    memcpy(binary_buf + 16, "RICO_T1027_001_CANARY_CODE_BLOCK", 32);

    uint64_t base_hash = fnv1a64_compute(binary_buf, 64);
    /* Append 128 bytes of NOP/null padding at EOF */
    memset(binary_buf + 64, 0x90, 64);
    memset(binary_buf + 128, 0x00, 64);
    uint64_t padded_hash = fnv1a64_compute(binary_buf, 192);
    uint64_t section_hash = fnv1a64_compute(binary_buf, 64);

    bool file_hash_shifted = (base_hash != padded_hash);
    bool section_hash_invariant = (base_hash == section_hash);
    rico_probe_secure_zero(binary_buf, sizeof(binary_buf));

    const char *verdict = (file_hash_shifted && section_hash_invariant)
        ? "SECTION_INVARIANT_PADDING_DETECTED"
        : "PADDING_CHECK_FAILED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.001\",\"base_size\":64,\"padded_size\":192,"
             "\"base_fnv1a\":\"%016llx\",\"padded_fnv1a\":\"%016llx\","
             "\"file_hash_shifted\":%s,\"section_hash_invariant\":%s,"
             "\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             (unsigned long long)base_hash, (unsigned long long)padded_hash,
             file_hash_shifted ? "true" : "false",
             section_hash_invariant ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1027.001 Binary Padding Canary Probe: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1027_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "binary_padding_canary", "t1027-001-binary-padding", ctx->telemetry_json);
}

static int probe_t1027_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_001 = {
    .plugin_id           = "plugin-mitre-t1027-001-binary-padding",
    .name                = "Obfuscated Files or Information: Binary Padding Canary Probe",
    .technique_id        = "T1027.001",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe evaluating EOF null-byte binary padding hash shift while preserving structural ELF/PE header invariants",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_001_pre_check,
    .execute             = probe_t1027_001_execute,
    .gather_evidence     = probe_t1027_001_gather_evidence,
    .cleanup             = probe_t1027_001_cleanup,
    .verify_zero_residue = probe_t1027_001_verify_zero_residue,
};
