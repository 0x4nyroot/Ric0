/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1074.001 - Data Staged: Local Data Staging Canary Probe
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
#include <stdbool.h>
#if !defined(_WIN32)
#include <unistd.h>
#include <sys/stat.h>
#endif

#include "rico_probe.h"

static void t1074_001_build_stage_path(char *buf, size_t cap) {
#if defined(_WIN32)
    const char *tmp = getenv("TEMP");
    snprintf(buf, cap, "%s\\rico_t1074_001_stage.tmp", (tmp && tmp[0]) ? tmp : "C:\\Windows\\Temp");
#else
    snprintf(buf, cap, "/tmp/.rico_t1074_001_stage_%ld.tmp", (long)getpid());
#endif
}

static int probe_t1074_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1074_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/tmp", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/tmp", &p2_exists, &p2_blocked);

    bool tmp_sticky_bit = false;
#if !defined(_WIN32)
    struct stat st_tmp;
    if (stat("/tmp", &st_tmp) == 0) {
        tmp_sticky_bit = ((st_tmp.st_mode & S_ISVTX) != 0);
    }
#endif

    char canary_path[256] = {0};
    t1074_001_build_stage_path(canary_path, sizeof(canary_path));

    const char *canary_payload = "RICO_T1074_001_EPHEMERAL_STAGED_CANARY\n";
    bool staged = false;
    (void)rico_probe_stage_canary_file(canary_path, canary_payload, &staged);

    char read_buf[128] = {0};
    size_t read_len = 0;
    bool verified_content = false;
    if (staged && rico_probe_read_text_bounded(canary_path, read_buf, sizeof(read_buf), &read_len) == 0) {
        verified_content = (strstr(read_buf, "RICO_T1074_001_EPHEMERAL_STAGED_CANARY") != NULL);
    }
    rico_probe_secure_zero(read_buf, sizeof(read_buf));
    rico_probe_remove_canary_file(canary_path);

    const char *verdict;
#if !defined(_WIN32)
    if (p1_exists && !tmp_sticky_bit) {
        verdict = "TMP_MISSING_STICKY_BIT_STAGING_RISK";
    } else
#endif
    if (staged && verified_content) {
        verdict = "LOCAL_DATA_STAGING_CANARY_VERIFIED_AND_WIPED";
    } else {
        verdict = "LOCAL_DATA_STAGING_BLOCKED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1074.001\",\"canary_staged\":%s,\"canary_verified\":%s,"
             "\"bytes_staged\":%zu,\"tmp_sticky_bit\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             staged ? "true" : "false", verified_content ? "true" : "false", read_len,
             tmp_sticky_bit ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1074.001 Local Data Staging Canary Probe: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1074_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "local_data_staging_canary", "t1074-001-local-staging", ctx->telemetry_json);
}

static int probe_t1074_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256] = {0};
    t1074_001_build_stage_path(canary_path, sizeof(canary_path));
    rico_probe_remove_canary_file(canary_path);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1074_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256] = {0};
    t1074_001_build_stage_path(canary_path, sizeof(canary_path));
#if !defined(_WIN32)
    ctx->system_residue_detected = (access(canary_path, F_OK) == 0);
#else
    FILE *fp = fopen(canary_path, "rb");
    if (fp) { fclose(fp); ctx->system_residue_detected = true; }
    else { ctx->system_residue_detected = false; }
#endif
    return ctx->system_residue_detected ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1074_001 = {
    .plugin_id           = "plugin-mitre-t1074-001-local-data-staging",
    .name                = "Data Staged: Local Data Staging Canary Probe",
    .technique_id        = "T1074.001",
    .tactic              = "collection",
    .description         = "Atomic probe auditing /tmp sticky bit hardening and staging/verifying/unlinking an ephemeral PID-scoped canary artifact with zero residue",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1074_001_pre_check,
    .execute             = probe_t1074_001_execute,
    .gather_evidence     = probe_t1074_001_gather_evidence,
    .cleanup             = probe_t1074_001_cleanup,
    .verify_zero_residue = probe_t1074_001_verify_zero_residue,
};
