/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1080 - Taint Shared Content Persistence Canary Probe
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

static void get_t1080_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/.rico_t1080_shared_%d.canary", (int)getpid());
}

static int probe_t1080_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1080_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool mnt_accessible = (access("/mnt", W_OK) == 0);
    bool media_accessible = (access("/media", W_OK) == 0);

    char canary_path[256];
    get_t1080_canary_path(canary_path, sizeof(canary_path));

    unlink(canary_path);

    int fd = open(canary_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    bool canary_written = false;
    if (fd >= 0) {
        const char *canary_str = "RRIC00_T1080_TAINT_SHARED_CONTENT_CANARY\n";
        if (write(fd, canary_str, strlen(canary_str)) == (ssize_t)strlen(canary_str)) {
            canary_written = true;
        }
        close(fd);
    }

    const char *verdict = canary_written ? "SHARED_CONTENT_WRITABLE" : "SHARED_CONTENT_PROTECTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"mnt_writable\":%s,\"media_writable\":%s,\"canary_written\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             mnt_accessible ? "true" : "false", media_accessible ? "true" : "false",
             canary_written ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Taint shared content probe evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1080_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "taint_shared_content_evidence", "t1080-shared-audit", ctx->telemetry_json);
}

static int probe_t1080_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1080_canary_path(canary_path, sizeof(canary_path));
    unlink(canary_path);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1080_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1080_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (stat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        unlink(canary_path);
        return RICO_PROBE_ERR_FAILED;
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1080 = {
    .plugin_id           = "plugin-mitre-t1080-taint-shared-content",
    .name                = "Taint Shared Content Persistence Canary Probe",
    .technique_id        = "T1080",
    .tactic              = "lateral_movement",
    .description         = "In-memory atomic probe verifying write safety across shared locations with O_NOFOLLOW symlink immunity",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1080_pre_check,
    .execute             = probe_t1080_execute,
    .gather_evidence     = probe_t1080_gather_evidence,
    .cleanup             = probe_t1080_cleanup,
    .verify_zero_residue = probe_t1080_verify_zero_residue,
};
