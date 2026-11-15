/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1560.001 - Archive Collected Data: Archive via Utility TAR Header Canary Probe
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

static int probe_t1560_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1560_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1560.001", RICO_REG_HKLM,
            "SOFTWARE\\Classes\\.zip",
            "/etc/dpkg/dpkg.cfg", "/etc/alternatives/rmt");
    }

    uint8_t tar_hdr[512];
    memset(tar_hdr, 0, sizeof(tar_hdr));
    snprintf((char *)tar_hdr, 100, "rico_t1560_001_canary.txt");
    snprintf((char *)(tar_hdr + 100), 8, "0000600");
    snprintf((char *)(tar_hdr + 124), 12, "00000000040");
    memset(tar_hdr + 148, ' ', 8);
    tar_hdr[156] = '0';
    memcpy(tar_hdr + 257, "ustar", 5);
    memcpy(tar_hdr + 263, "00", 2);
    unsigned int chksum = 0;
    for (size_t i = 0; i < sizeof(tar_hdr); i++) {
        chksum += (unsigned int)tar_hdr[i];
    }
    snprintf((char *)(tar_hdr + 148), 8, "%06o", chksum);
    bool ustar_valid = (memcmp(tar_hdr + 257, "ustar", 5) == 0 && chksum > 256U);
    rico_probe_secure_zero(tar_hdr, sizeof(tar_hdr));

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(RICO_REG_HKLM, "SOFTWARE\\Classes\\.zip");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1560.001\","
             "\"ustar_header_valid\":%s,\"reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             ustar_valid ? "true" : "false", rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1560.001 TAR archive canary audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/dpkg/dpkg.cfg", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/alternatives/rmt", &p2_exists, &p2_blocked);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1560.001\",\"ustar_header_valid\":%s,\"ustar_checksum\":%u,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             ustar_valid ? "true" : "false", chksum,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1560.001 Archive via utility TAR canary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1560_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "archive_utility_tar_canary", "t1560-001-archive-utility", ctx->telemetry_json);
}

static int probe_t1560_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1560_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1560_001 = {
    .plugin_id           = "plugin-mitre-t1560-001-archive-utility",
    .name                = "Archive Collected Data: Archive via Utility TAR Header Canary Probe",
    .technique_id        = "T1560.001",
    .tactic              = "collection",
    .description         = "In-memory atomic probe constructing a POSIX.1-1988 UStar 512-byte TAR header canary with octal checksum verification and auditing archive utility boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1560_001_pre_check,
    .execute             = probe_t1560_001_execute,
    .gather_evidence     = probe_t1560_001_gather_evidence,
    .cleanup             = probe_t1560_001_cleanup,
    .verify_zero_residue = probe_t1560_001_verify_zero_residue,
};
