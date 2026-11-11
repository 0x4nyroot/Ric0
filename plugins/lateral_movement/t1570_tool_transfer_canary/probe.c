/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1570 - Lateral Tool Transfer Canary Probe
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

static void get_t1570_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/.rico_t1570_tool_transfer_%d.canary", (int)getpid());
}

static int probe_t1570_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1570_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char canary_path[256];
    get_t1570_canary_path(canary_path, sizeof(canary_path));

    unlink(canary_path);

    int fd = open(canary_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    bool write_ok = false;
    if (fd >= 0) {
        const char *token = "RRIC00_T1570_LATERAL_TOOL_TRANSFER_SIMULATED_PAYLOAD\n";
        ssize_t written = write(fd, token, strlen(token));
        if (written == (ssize_t)strlen(token)) {
            write_ok = true;
        }
        close(fd);
    }

    bool file_exists = (access(canary_path, F_OK) == 0);
    const char *verdict = (write_ok && file_exists) ? "STAGE_WRITABLE_VERIFIED" : "STAGE_WRITE_BLOCKED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"staging_path\":\"%s\",\"write_success\":%s,\"file_verified\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             canary_path, write_ok ? "true" : "false", file_exists ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Lateral tool transfer canary evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1570_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "tool_transfer_evidence", "t1570-staging-audit", ctx->telemetry_json);
}

static int probe_t1570_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1570_canary_path(canary_path, sizeof(canary_path));
    unlink(canary_path);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1570_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1570_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (stat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        unlink(canary_path);
        return RICO_PROBE_ERR_FAILED;
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1570 = {
    .plugin_id           = "plugin-mitre-t1570-tool-transfer",
    .name                = "Lateral Tool Transfer Canary Probe",
    .technique_id        = "T1570",
    .tactic              = "lateral_movement",
    .description         = "In-memory atomic probe verifying temporary staging path writability with O_NOFOLLOW symlink immunity and instant zero-residue wipe",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1570_pre_check,
    .execute             = probe_t1570_execute,
    .gather_evidence     = probe_t1570_gather_evidence,
    .cleanup             = probe_t1570_cleanup,
    .verify_zero_residue = probe_t1570_verify_zero_residue,
};
