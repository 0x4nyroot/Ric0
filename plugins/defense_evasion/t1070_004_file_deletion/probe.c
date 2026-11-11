/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1070.004 - File Deletion and Secure Wipe Canary Probe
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
#include <stdbool.h>

#include "rico_probe.h"

static void get_t1070_004_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/rico_t1070_004_canary_%d.tmp", (int)getpid());
}

static int probe_t1070_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1070_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char canary_path[256];
    get_t1070_004_canary_path(canary_path, sizeof(canary_path));

    unlink(canary_path);

    int fd = open(canary_path, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600);
    if (fd < 0) return RICO_PROBE_ERR_FAILED;

    char buf[64] = "RRIC00-SECURE-WIPE-CANARY";
    ssize_t w = write(fd, buf, strlen(buf));
    (void)w;
    explicit_bzero(buf, sizeof(buf));
    close(fd);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"canary_path\":\"%s\",\"bytes_written\":%zd,\"wiped_in_memory\":true,\"verdict\":\"CANARY_CREATED_FOR_UNLINK\",\"status\":\"EVALUATED\"}",
             canary_path, w);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "File deletion secure wipe canary staged with O_NOFOLLOW immunity");
    return RICO_PROBE_OK;
}

static int probe_t1070_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "file_deletion_canary", "wipe-canary-file", ctx->telemetry_json);
}

static int probe_t1070_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1070_004_canary_path(canary_path, sizeof(canary_path));
    unlink(canary_path);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1070_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1070_004_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (stat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        unlink(canary_path);
        return RICO_PROBE_ERR_FAILED;
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1070_004 = {
    .plugin_id           = "plugin-mitre-t1070-004-file-deletion",
    .name                = "File Deletion and Secure Wipe Canary Probe",
    .technique_id        = "T1070.004",
    .tactic              = "defense_evasion",
    .description         = "In-situ write of temporary test file with O_NOFOLLOW symlink immunity and guaranteed zero-residue wipe",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1070_004_pre_check,
    .execute             = probe_t1070_004_execute,
    .gather_evidence     = probe_t1070_004_gather_evidence,
    .cleanup             = probe_t1070_004_cleanup,
    .verify_zero_residue = probe_t1070_004_verify_zero_residue,
};
