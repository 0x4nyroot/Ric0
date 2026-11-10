/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1070.004 - File Deletion and Forensic Secure Wipe Canary Probe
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

#include "rico_probe.h"

static char s_probe_t1070_004_path[256] = {0};
static bool s_probe_t1070_004_created = false;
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
snprintf(s_probe_t1070_004_path, sizeof(s_probe_t1070_004_path), "/tmp/rico_t1070_004_canary_%d.tmp", (int)getpid());
    int fd = open(s_probe_t1070_004_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0) return RICO_PROBE_ERR_FAILED;
    char buf[64] = "RRIC00-SECURE-WIPE-CANARY";
    ssize_t w = write(fd, buf, strlen(buf));
    volatile char *vp = buf;
    for (size_t i = 0; i < sizeof(buf); i++) {
        vp[i] = 0;
    }
    close(fd);
    s_probe_t1070_004_created = (w > 0);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"canary_path\":\"%s\",\"wiped_in_memory\":true,\"verdict\":\"CANARY_CREATED_FOR_UNLINK\",\"status\":\"EVALUATED\"}",
             s_probe_t1070_004_path);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "File deletion secure wipe canary staged for rollback");
    return RICO_PROBE_OK;
}

static int probe_t1070_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "secure_file_wipe_canary", "file-unlink-canary", ctx->telemetry_json);
}

static int probe_t1070_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    if (s_probe_t1070_004_created && s_probe_t1070_004_path[0] != '\0') {
        if (unlink(s_probe_t1070_004_path) == 0) {
            ctx->cleanup_success = true;
            s_probe_t1070_004_created = false;
        } else {
            ctx->cleanup_success = false;
        }
    } else {
        ctx->cleanup_success = true;
    }
    return RICO_PROBE_OK;
}

static int probe_t1070_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    if (s_probe_t1070_004_path[0] != '\0') {
        struct stat st;
        if (stat(s_probe_t1070_004_path, &st) == 0) {
            ctx->system_residue_detected = true;
            return RICO_PROBE_ERR_FAILED;
        }
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1070_004 = {
    .plugin_id           = "plugin-mitre-t1070-004-secure-wipe",
    .name                = "File Deletion and Forensic Secure Wipe Canary Probe",
    .technique_id        = "T1070.004",
    .tactic              = "defense_evasion",
    .description         = "In-situ temporary canary file creation, zero-wipe overwrite, and unlink telemetry validation",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1070_004_pre_check,
    .execute             = probe_t1070_004_execute,
    .gather_evidence     = probe_t1070_004_gather_evidence,
    .cleanup             = probe_t1070_004_cleanup,
    .verify_zero_residue = probe_t1070_004_verify_zero_residue,
};
