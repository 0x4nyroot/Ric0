/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1548.002 - Bypass User Account Control (UAC) Elevation Audit Probe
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
static void probe_t1548_002_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/rico_t1548_002_canary_%d.policy", (int)getpid());
}
#endif
static int probe_t1548_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1548_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    HKEY hkey = NULL;
    LONG res = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", 0, KEY_WRITE, &hkey);
    bool write_blocked = (res != ERROR_SUCCESS);
    if (!write_blocked && hkey) RegCloseKey(hkey);
    const char *verdict = write_blocked ? "WIN32_DACL_WRITE_BLOCKED" : "WIN32_DACL_WRITABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1548.002\",\"dacl_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             write_blocked ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1548.002 Windows DACL audit completed: %s", verdict);
    return RICO_PROBE_OK;
#else
    char canary_path[256];
    probe_t1548_002_canary_path(canary_path, sizeof(canary_path));
    unlink(canary_path);

    bool canary_staged = false;
    int fd = open(canary_path, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600);
    if (fd >= 0) {
        const char *payload = "RRIC00_CANARY_T1548.002_VALIDATION_ARTIFACT\n";
        ssize_t w = write(fd, payload, strlen(payload));
        close(fd);
        canary_staged = (w > 0);
    }

    bool path1_write_blocked = (access("/etc/polkit-1/rules.d", W_OK) != 0);
    bool path2_write_blocked = (access("/usr/bin/pkexec", W_OK) != 0);
    const char *verdict = canary_staged ? "CANARY_STAGED_AND_AUDITED" : "CANARY_STAGE_BLOCKED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1548.002\",\"canary_staged\":%s,\"path1_write_blocked\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             canary_staged ? "true" : "false",
             path1_write_blocked ? "true" : "false",
             path2_write_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1548.002 validation probe completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1548_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "uac_elevation_audit", "t1548-002-uac-audit", ctx->telemetry_json);
}

static int probe_t1548_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if !defined(_WIN32)
    char canary_path[256];
    probe_t1548_002_canary_path(canary_path, sizeof(canary_path));
    unlink(canary_path);
#endif
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1548_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if !defined(_WIN32)
    char canary_path[256];
    probe_t1548_002_canary_path(canary_path, sizeof(canary_path));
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

const rico_probe_def_t g_probe_t1548_002 = {
    .plugin_id           = "plugin-mitre-t1548-002-bypass-uac",
    .name                = "Bypass User Account Control (UAC) Elevation Audit Probe",
    .technique_id        = "T1548.002",
    .tactic              = "privilege_escalation",
    .description         = "In-situ atomic probe auditing Windows UAC policy keys and Linux Polkit pkexec/rules.d elevation boundaries with zero residue",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1548_002_pre_check,
    .execute             = probe_t1548_002_execute,
    .gather_evidence     = probe_t1548_002_gather_evidence,
    .cleanup             = probe_t1548_002_cleanup,
    .verify_zero_residue = probe_t1548_002_verify_zero_residue,
};
