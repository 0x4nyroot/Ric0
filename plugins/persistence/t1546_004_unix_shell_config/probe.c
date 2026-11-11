/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1546.004 - Unix Shell Configuration Modification Canary Probe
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

static void get_t1546_004_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/rico_t1546_004_shell_canary_%d.sh", (int)getpid());
}

static int probe_t1546_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char canary_path[256];
    get_t1546_004_canary_path(canary_path, sizeof(canary_path));

    unlink(canary_path);

    bool canary_created = false;
    int fd = open(canary_path, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600);
    if (fd >= 0) {
        const char *rc_content = "# Rric00 shell rc canary\nexport RICO_CANARY_ACTIVE=1\n";
        ssize_t w = write(fd, rc_content, strlen(rc_content));
        close(fd);
        canary_created = (w > 0);
    }

    bool etc_bashrc_writable = (access("/etc/bash.bashrc", W_OK) == 0 || access("/etc/bashrc", W_OK) == 0);
    const char *verdict = canary_created ? "SHELL_CONFIG_CANARY_STAGED" : "SHELL_CONFIG_CANARY_FAILED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"canary_file\":\"%s\",\"staged\":%s,\"etc_bashrc_writable\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             canary_path, canary_created ? "true" : "false", etc_bashrc_writable ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Unix shell configuration canary evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1546_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "shell_config_canary_evidence", "shell-rc-canary", ctx->telemetry_json);
}

static int probe_t1546_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1546_004_canary_path(canary_path, sizeof(canary_path));
    unlink(canary_path);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1546_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1546_004_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (stat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        unlink(canary_path);
        return RICO_PROBE_ERR_FAILED;
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1546_004 = {
    .plugin_id           = "plugin-mitre-t1546-004-unix-shell-config",
    .name                = "Unix Shell Configuration Modification Canary Probe",
    .technique_id        = "T1546.004",
    .tactic              = "persistence",
    .description         = "In-situ atomic probe testing shell rc canary staging with O_NOFOLLOW symlink immunity and immediate rollback",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1546_004_pre_check,
    .execute             = probe_t1546_004_execute,
    .gather_evidence     = probe_t1546_004_gather_evidence,
    .cleanup             = probe_t1546_004_cleanup,
    .verify_zero_residue = probe_t1546_004_verify_zero_residue,
};
