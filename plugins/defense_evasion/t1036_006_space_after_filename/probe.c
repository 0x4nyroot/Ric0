/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1036.006 - Space after Filename Masquerading Canary Probe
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
static void probe_t1036_006_canary_path(char *buf, size_t max, bool with_trailing_space) {
    snprintf(buf, max, "/tmp/rico_t1036_006_canary_%d.txt%s",
             (int)getpid(), with_trailing_space ? " " : "");
}
#endif
static int probe_t1036_006_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1036_006_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1036.006", RICO_REG_HKLM,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer",
        "/tmp", "/var/tmp");
#else
    char canary_path[256];
    char trimmed_path[256];
    probe_t1036_006_canary_path(canary_path, sizeof(canary_path), true);
    probe_t1036_006_canary_path(trimmed_path, sizeof(trimmed_path), false);
    rico_probe_remove_canary_file(canary_path);

    bool canary_staged = false;
    bool preserves_trailing_space = false;
    if (rico_probe_stage_canary_file(
            canary_path, "RRIC00_CANARY_T1036.006_TRAILING_SPACE\n", &canary_staged) == 0 &&
        canary_staged) {
        struct stat st_space;
        struct stat st_trimmed;
        bool exists_with_space = (lstat(canary_path, &st_space) == 0);
        bool exists_trimmed = (lstat(trimmed_path, &st_trimmed) == 0);
        preserves_trailing_space = (exists_with_space && !exists_trimmed);
    }

    struct stat tmp_st;
    bool tmp_sticky = (stat("/tmp", &tmp_st) == 0 && (tmp_st.st_mode & S_ISVTX) != 0);
    const char *verdict = canary_staged
                              ? (preserves_trailing_space ? "TRAILING_SPACE_PRESERVED_BY_VFS" : "TRAILING_SPACE_CANONICALIZED")
                              : "CANARY_STAGE_BLOCKED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1036.006\",\"canary_staged\":%s,"
             "\"vfs_preserves_trailing_space\":%s,\"tmp_sticky_bit\":%s,"
             "\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             canary_staged ? "true" : "false",
             preserves_trailing_space ? "true" : "false",
             tmp_sticky ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1036.006 trailing-space filename audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1036_006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "space_filename_canary", "t1036-006-space-canary", ctx->telemetry_json);
}

static int probe_t1036_006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if !defined(_WIN32)
    char canary_path[256];
    probe_t1036_006_canary_path(canary_path, sizeof(canary_path), true);
    rico_probe_remove_canary_file(canary_path);
#endif
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1036_006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if !defined(_WIN32)
    char canary_path[256];
    probe_t1036_006_canary_path(canary_path, sizeof(canary_path), true);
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

const rico_probe_def_t g_probe_t1036_006 = {
    .plugin_id           = "plugin-mitre-t1036-006-space-filename",
    .name                = "Space after Filename Masquerading Canary Probe",
    .technique_id        = "T1036.006",
    .tactic              = "defense_evasion",
    .description         = "In-situ atomic probe staging a trailing-whitespace filename canary with O_NOFOLLOW and verifying immediate rollback",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1036_006_pre_check,
    .execute             = probe_t1036_006_execute,
    .gather_evidence     = probe_t1036_006_gather_evidence,
    .cleanup             = probe_t1036_006_cleanup,
    .verify_zero_residue = probe_t1036_006_verify_zero_residue,
};
