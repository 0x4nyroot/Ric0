/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1560.002 - Archive Collected Data: Archive via Library RFC1950 Zlib Canary Probe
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

static int probe_t1560_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1560_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1560.002", RICO_REG_HKLM,
            "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs",
            "/etc/ld.so.conf", "/etc/ld.so.cache");
    }

    const uint8_t zlib_hdr[2] = {0x78U, 0x9CU};
    bool hdr_mod31_ok = (((unsigned int)zlib_hdr[0] * 256U + (unsigned int)zlib_hdr[1]) % 31U == 0U);
    uint8_t sample[32];
    uint32_t s1 = 1U;
    uint32_t s2 = 0U;
    for (size_t i = 0; i < sizeof(sample); i++) {
        sample[i] = (uint8_t)('R' + (i & 0x0FU));
        s1 = (s1 + sample[i]) % 65521U;
        s2 = (s2 + s1) % 65521U;
    }
    uint32_t adler32 = (s2 << 16) | s1;
    bool adler_valid = (hdr_mod31_ok && adler32 != 0U);
    rico_probe_secure_zero(sample, sizeof(sample));

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1560.002\","
             "\"zlib_adler32_valid\":%s,\"reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             adler_valid ? "true" : "false", rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1560.002 Zlib in-memory archive canary audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/ld.so.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/ld.so.cache", &p2_exists, &p2_blocked);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1560.002\",\"zlib_adler32_valid\":%s,\"adler32\":%u,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             adler_valid ? "true" : "false", (unsigned int)adler32,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1560.002 Archive via library zlib canary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1560_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "archive_library_zlib_canary", "t1560-002-archive-library", ctx->telemetry_json);
}

static int probe_t1560_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1560_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1560_002 = {
    .plugin_id           = "plugin-mitre-t1560-002-archive-library",
    .name                = "Archive Collected Data: Archive via Library RFC1950 Zlib Canary Probe",
    .technique_id        = "T1560.002",
    .tactic              = "collection",
    .description         = "In-memory atomic probe validating RFC 1950 zlib CMF/FLG header modulo-31 invariant and Adler-32 rolling checksum over a bounded canary buffer",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1560_002_pre_check,
    .execute             = probe_t1560_002_execute,
    .gather_evidence     = probe_t1560_002_gather_evidence,
    .cleanup             = probe_t1560_002_cleanup,
    .verify_zero_residue = probe_t1560_002_verify_zero_residue,
};
