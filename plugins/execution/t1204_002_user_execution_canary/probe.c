/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1204.002 - Benign File Signature Canary Probe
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

static void get_t1204_002_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/rico_t1204_002_canary_%d.dat", (int)getpid());
}

static int probe_t1204_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1204_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char canary_path[256];
    get_t1204_002_canary_path(canary_path, sizeof(canary_path));

    unlink(canary_path);

    int fd = open(canary_path, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600);
    if (fd < 0) return RICO_PROBE_ERR_FAILED;

    const char *marker = "RRIC00-VALIDATION-CANARY-SIGNATURE-NON-EXECUTABLE\n";
    ssize_t w = write(fd, marker, strlen(marker));
    close(fd);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"canary_file\":\"%s\",\"bytes_written\":%d,\"verdict\":\"SIGNATURE_CANARY_STAGED\",\"status\":\"EVALUATED\"}",
             canary_path, (int)w);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Benign file signature canary staged with O_NOFOLLOW immunity");
    return RICO_PROBE_OK;
}

static int probe_t1204_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "user_execution_canary_evidence", "user-exec-marker", ctx->telemetry_json);
}

static int probe_t1204_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1204_002_canary_path(canary_path, sizeof(canary_path));
    unlink(canary_path);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1204_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1204_002_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (stat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        unlink(canary_path);
        return RICO_PROBE_ERR_FAILED;
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1204_002 = {
    .plugin_id           = "plugin-mitre-t1204-002-user-exec-canary",
    .name                = "Benign File Signature Canary Staging Probe",
    .technique_id        = "T1204.002",
    .tactic              = "execution",
    .description         = "In-situ write of non-executable benign validation marker with O_NOFOLLOW symlink immunity and immediate rollback",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1204_002_pre_check,
    .execute             = probe_t1204_002_execute,
    .gather_evidence     = probe_t1204_002_gather_evidence,
    .cleanup             = probe_t1204_002_cleanup,
    .verify_zero_residue = probe_t1204_002_verify_zero_residue,
};
