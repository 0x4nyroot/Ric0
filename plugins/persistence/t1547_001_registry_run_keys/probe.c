/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1547.001 - Registry Run Keys & Autostart Persistence Canary Probe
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

#if defined(_WIN32)
#include <windows.h>
#endif

#include "rico_probe.h"

#if !defined(_WIN32)
static void get_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/rico_t1547_001_run_canary_%d.reg", (int)getpid());
}
#endif

static int probe_t1547_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1547_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    HKEY hkey = NULL;
    LONG res = RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_READ, &hkey);
    bool run_key_accessible = (res == ERROR_SUCCESS);
    if (run_key_accessible) RegCloseKey(hkey);
    const char *verdict = run_key_accessible ? "RUN_KEY_READ_SUCCESS" : "RUN_KEY_ACCESS_DENIED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"run_key_accessible\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             run_key_accessible ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Windows Registry Run Keys evaluated: %s", verdict);
    return RICO_PROBE_OK;
#else
    char canary_path[256];
    get_canary_path(canary_path, sizeof(canary_path));

    /* Defensive unlink prior to create to prevent symlink following */
    unlink(canary_path);

    bool canary_created = false;
    int fd = open(canary_path, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600);
    if (fd >= 0) {
        const char *reg_entry = "[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\n\"Rric00Canary\"=\"C:\\\\Windows\\\\System32\\\\cmd.exe\"\n";
        ssize_t w = write(fd, reg_entry, strlen(reg_entry));
        close(fd);
        canary_created = (w > 0);
    }

    bool autostart_protected = (access("/etc/xdg/autostart", W_OK) != 0);
    const char *verdict = canary_created ? "RUN_KEY_CANARY_STAGED" : "RUN_KEY_CANARY_FAILED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"canary_file\":\"%s\",\"staged\":%s,\"xdg_autostart_protected\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             canary_path, canary_created ? "true" : "false", autostart_protected ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Registry Run Keys / autostart canary staged: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1547_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "run_key_canary_evidence", "reg-run-canary", ctx->telemetry_json);
}

static int probe_t1547_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if !defined(_WIN32)
    char canary_path[256];
    get_canary_path(canary_path, sizeof(canary_path));
    unlink(canary_path);
#endif
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1547_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if !defined(_WIN32)
    char canary_path[256];
    get_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (stat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        unlink(canary_path);
        return RICO_PROBE_ERR_FAILED;
    }
#endif
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1547_001 = {
    .plugin_id           = "plugin-mitre-t1547-001-reg-run-keys",
    .name                = "Registry Run Keys Canary Probe",
    .technique_id        = "T1547.001",
    .tactic              = "persistence",
    .description         = "In-situ atomic probe testing Run key persistence staging with O_NOFOLLOW symlink immunity and immediate rollback",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1547_001_pre_check,
    .execute             = probe_t1547_001_execute,
    .gather_evidence     = probe_t1547_001_gather_evidence,
    .cleanup             = probe_t1547_001_cleanup,
    .verify_zero_residue = probe_t1547_001_verify_zero_residue,
};
