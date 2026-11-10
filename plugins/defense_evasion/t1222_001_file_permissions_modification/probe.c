/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1222.001 - File Permissions Modification Canary and Rollback Probe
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

static char s_probe_t1222_001_path[256] = {0};
static bool s_probe_t1222_001_created = false;
static int probe_t1222_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1222_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
snprintf(s_probe_t1222_001_path, sizeof(s_probe_t1222_001_path), "/tmp/rico_t1222_001_canary_%d.tmp", (int)getpid());
    int fd = open(s_probe_t1222_001_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0) return RICO_PROBE_ERR_FAILED;
    close(fd);
    s_probe_t1222_001_created = true;
    bool chmod_ok = (chmod(s_probe_t1222_001_path, 0640) == 0);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"canary_path\":\"%s\",\"chmod_transition_ok\":%s,\"verdict\":\"CHMOD_TELEMETRY_EMITTED\",\"status\":\"EVALUATED\"}",
             s_probe_t1222_001_path, chmod_ok ? "true" : "false");

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "File permission modification canary executed");
    return RICO_PROBE_OK;
}

static int probe_t1222_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "chmod_modification_canary", "chmod-canary-file", ctx->telemetry_json);
}

static int probe_t1222_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    if (s_probe_t1222_001_created && s_probe_t1222_001_path[0] != '\0') {
        if (unlink(s_probe_t1222_001_path) == 0) {
            ctx->cleanup_success = true;
            s_probe_t1222_001_created = false;
        } else {
            ctx->cleanup_success = false;
        }
    } else {
        ctx->cleanup_success = true;
    }
    return RICO_PROBE_OK;
}

static int probe_t1222_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    if (s_probe_t1222_001_path[0] != '\0') {
        struct stat st;
        if (stat(s_probe_t1222_001_path, &st) == 0) {
            ctx->system_residue_detected = true;
            return RICO_PROBE_ERR_FAILED;
        }
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1222_001 = {
    .plugin_id           = "plugin-mitre-t1222-001-chmod-canary",
    .name                = "File Permissions Modification Canary and Rollback Probe",
    .technique_id        = "T1222.001",
    .tactic              = "defense_evasion",
    .description         = "In-situ temporary canary file chmod transition (0600 -> 0640) with immediate unlink rollback",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1222_001_pre_check,
    .execute             = probe_t1222_001_execute,
    .gather_evidence     = probe_t1222_001_gather_evidence,
    .cleanup             = probe_t1222_001_cleanup,
    .verify_zero_residue = probe_t1222_001_verify_zero_residue,
};
