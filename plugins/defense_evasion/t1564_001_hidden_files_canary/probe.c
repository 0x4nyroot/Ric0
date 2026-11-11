/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1564.001 - Hidden Dotfile Canary Probe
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

static void get_t1564_001_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/.rico_t1564_001_canary_%d", (int)getpid());
}

static int probe_t1564_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1564_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char canary_path[256];
    get_t1564_001_canary_path(canary_path, sizeof(canary_path));

    unlink(canary_path);

    int fd = open(canary_path, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600);
    if (fd < 0) return RICO_PROBE_ERR_FAILED;
    close(fd);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"hidden_canary_path\":\"%s\",\"verdict\":\"HIDDEN_ARTIFACT_CANARY_CREATED\",\"status\":\"EVALUATED\"}",
             canary_path);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Hidden dotfile canary created with O_NOFOLLOW symlink immunity");
    return RICO_PROBE_OK;
}

static int probe_t1564_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "hidden_file_canary", "dotfile-canary", ctx->telemetry_json);
}

static int probe_t1564_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1564_001_canary_path(canary_path, sizeof(canary_path));
    unlink(canary_path);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1564_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1564_001_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (stat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        unlink(canary_path);
        return RICO_PROBE_ERR_FAILED;
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1564_001 = {
    .plugin_id           = "plugin-mitre-t1564-001-hidden-canary",
    .name                = "Hidden Dotfile Artifact Canary Staging Probe",
    .technique_id        = "T1564.001",
    .tactic              = "defense_evasion",
    .description         = "In-situ creation of dot-prefixed hidden canary file with O_NOFOLLOW symlink immunity and immediate rollback",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1564_001_pre_check,
    .execute             = probe_t1564_001_execute,
    .gather_evidence     = probe_t1564_001_gather_evidence,
    .cleanup             = probe_t1564_001_cleanup,
    .verify_zero_residue = probe_t1564_001_verify_zero_residue,
};
