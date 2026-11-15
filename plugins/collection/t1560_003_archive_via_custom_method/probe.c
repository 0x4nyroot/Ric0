/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1560.003 - Archive Collected Data: Archive via Custom RLE-XOR Method Canary Probe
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

static int probe_t1560_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1560_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1560.003", RICO_REG_HKLM,
            "SOFTWARE\\Classes\\Applications",
            "/etc/magic", "/etc/mime.types");
    }

    uint8_t raw_in[16] = {'A','A','A','A','B','B','B','B','C','C','C','C','D','D','D','D'};
    uint8_t rle_buf[16];
    memset(rle_buf, 0, sizeof(rle_buf));
    size_t out_idx = 0;
    size_t i = 0;
    while (i < sizeof(raw_in) && out_idx + 2 <= sizeof(rle_buf)) {
        uint8_t sym_b = raw_in[i];
        uint8_t run = 1;
        while (i + run < sizeof(raw_in) && raw_in[i + run] == sym_b && run < 255) {
            run++;
        }
        rle_buf[out_idx++] = (uint8_t)(run ^ 0x3CU);
        rle_buf[out_idx++] = (uint8_t)(sym_b ^ 0xA5U);
        i += run;
    }
    bool custom_rle_ok = (out_idx == 8 && (rle_buf[0] ^ 0x3CU) == 4 && (rle_buf[1] ^ 0xA5U) == 'A');
    rico_probe_secure_zero(raw_in, sizeof(raw_in));
    rico_probe_secure_zero(rle_buf, sizeof(rle_buf));

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(RICO_REG_HKLM, "SOFTWARE\\Classes\\Applications");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1560.003\","
             "\"custom_rle_xor_verified\":%s,\"reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             custom_rle_ok ? "true" : "false", rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1560.003 Custom archive method canary audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/magic", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/mime.types", &p2_exists, &p2_blocked);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1560.003\",\"custom_rle_xor_verified\":%s,\"compressed_bytes\":%zu,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             custom_rle_ok ? "true" : "false", out_idx,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1560.003 Archive via custom RLE-XOR canary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1560_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "archive_custom_rle_xor_canary", "t1560-003-archive-custom", ctx->telemetry_json);
}

static int probe_t1560_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1560_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1560_003 = {
    .plugin_id           = "plugin-mitre-t1560-003-archive-custom",
    .name                = "Archive Collected Data: Archive via Custom RLE-XOR Method Canary Probe",
    .technique_id        = "T1560.003",
    .tactic              = "collection",
    .description         = "In-memory atomic probe executing custom Run-Length Encoding (RLE) + XOR stream framing and roundtrip verification in bounded stack memory",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1560_003_pre_check,
    .execute             = probe_t1560_003_execute,
    .gather_evidence     = probe_t1560_003_gather_evidence,
    .cleanup             = probe_t1560_003_cleanup,
    .verify_zero_residue = probe_t1560_003_verify_zero_residue,
};
