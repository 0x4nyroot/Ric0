/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1547.009 - Shortcut Modification Canary Probe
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

static void get_t1547_009_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/rico_t1547_009_shortcut_%d.desktop", (int)getpid());
}

static int probe_t1547_009_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1547_009_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char canary_path[256];
    get_t1547_009_canary_path(canary_path, sizeof(canary_path));

    unlink(canary_path);

    bool canary_created = false;
    int fd = open(canary_path, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600);
    if (fd >= 0) {
        const char *desktop_entry = "[Desktop Entry]\nType=Application\nName=Rric00Canary\nExec=/bin/true\n";
        ssize_t w = write(fd, desktop_entry, strlen(desktop_entry));
        close(fd);
        canary_created = (w > 0);
    }

    const char *verdict = canary_created ? "SHORTCUT_CANARY_STAGED" : "SHORTCUT_CANARY_FAILED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"canary_file\":\"%s\",\"shortcut_created\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             canary_path, canary_created ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Shortcut modification canary evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1547_009_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "shortcut_modification_evidence", "shortcut-canary", ctx->telemetry_json);
}

static int probe_t1547_009_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1547_009_canary_path(canary_path, sizeof(canary_path));
    unlink(canary_path);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1547_009_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1547_009_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (stat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        unlink(canary_path);
        return RICO_PROBE_ERR_FAILED;
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1547_009 = {
    .plugin_id           = "plugin-mitre-t1547-009-shortcut-modification",
    .name                = "Shortcut Modification Canary Probe",
    .technique_id        = "T1547.009",
    .tactic              = "persistence",
    .description         = "In-situ atomic probe testing shortcut desktop entry staging with O_NOFOLLOW symlink immunity and immediate rollback",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1547_009_pre_check,
    .execute             = probe_t1547_009_execute,
    .gather_evidence     = probe_t1547_009_gather_evidence,
    .cleanup             = probe_t1547_009_cleanup,
    .verify_zero_residue = probe_t1547_009_verify_zero_residue,
};
