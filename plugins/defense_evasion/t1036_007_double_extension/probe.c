/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1036.007 - Double File Extension Masquerading Canary Probe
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

#if !defined(_WIN32)
static void probe_t1036_007_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/rico_t1036_007_canary_%d.pdf.exe", (int)getpid());
}
#endif
static int probe_t1036_007_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1036_007_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced");
    uint32_t hide_file_ext = 0;
    bool hide_ext_set = (rico_probe_read_reg_dword(
        RICO_REG_HKCU, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        "HideFileExt", &hide_file_ext) == 0);
    const char *verdict = rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1036.007\",\"reg_status\":\"%s\","
             "\"dacl_write_blocked\":%s,\"hide_file_ext_present\":%s,\"hide_file_ext_value\":%u,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st),
             (reg_st != RICO_PATH_WRITABLE) ? "true" : "false",
             hide_ext_set ? "true" : "false",
             (unsigned int)hide_file_ext,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1036.007 Windows double-extension policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    char canary_path[256];
    probe_t1036_007_canary_path(canary_path, sizeof(canary_path));
    rico_probe_remove_canary_file(canary_path);

    bool canary_staged = false;
    if (rico_probe_stage_canary_file(
            canary_path, "RRIC00_CANARY_T1036.007_DOUBLE_EXT\n", &canary_staged) == 0 &&
        canary_staged) {
        struct stat st;
        canary_staged = (lstat(canary_path, &st) == 0);
    }

    struct stat tmp_st;
    bool tmp_sticky = (stat("/tmp", &tmp_st) == 0 && (tmp_st.st_mode & S_ISVTX) != 0);
    const char *verdict = canary_staged ? "DOUBLE_EXT_STAGING_PERMITTED" : "CANARY_STAGE_BLOCKED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1036.007\",\"canary_staged\":%s,\"tmp_sticky_bit\":%s,"
             "\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             canary_staged ? "true" : "false",
             tmp_sticky ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1036.007 double-extension canary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1036_007_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "double_extension_canary", "t1036-007-dbl-canary", ctx->telemetry_json);
}

static int probe_t1036_007_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if !defined(_WIN32)
    char canary_path[256];
    probe_t1036_007_canary_path(canary_path, sizeof(canary_path));
    rico_probe_remove_canary_file(canary_path);
#endif
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1036_007_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if !defined(_WIN32)
    char canary_path[256];
    probe_t1036_007_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (lstat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        rico_probe_remove_canary_file(canary_path);
        return RICO_PROBE_ERR_FAILED;
    }
#endif
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1036_007 = {
    .plugin_id           = "plugin-mitre-t1036-007-double-ext",
    .name                = "Double File Extension Masquerading Canary Probe",
    .technique_id        = "T1036.007",
    .tactic              = "defense_evasion",
    .description         = "In-situ atomic probe staging a benign double-extension (.pdf.exe) canary artifact and verifying zero residue after cleanup",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1036_007_pre_check,
    .execute             = probe_t1036_007_execute,
    .gather_evidence     = probe_t1036_007_gather_evidence,
    .cleanup             = probe_t1036_007_cleanup,
    .verify_zero_residue = probe_t1036_007_verify_zero_residue,
};
