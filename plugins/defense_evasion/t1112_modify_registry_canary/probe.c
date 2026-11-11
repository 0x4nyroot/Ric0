/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1112 - Registry Modification Canary Probe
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

#if defined(_WIN32)
#include <windows.h>
#endif

#include "rico_probe.h"

#if !defined(_WIN32)
static void get_t1112_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/rico_t1112_reg_canary_%d.conf", (int)getpid());
}
#endif

static int probe_t1112_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1112_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    HKEY hkey = NULL;
    LONG res = RegOpenKeyExA(HKEY_CURRENT_USER, "Software", 0, KEY_READ, &hkey);
    bool reg_ok = (res == ERROR_SUCCESS);
    if (reg_ok) RegCloseKey(hkey);
    const char *verdict = reg_ok ? "REGISTRY_USER_HIVE_ACCESSIBLE" : "REGISTRY_ACCESS_DENIED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"registry_accessible\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             reg_ok ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Windows Registry modification evaluated: %s", verdict);
    return RICO_PROBE_OK;
#else
    char canary_path[256];
    get_t1112_canary_path(canary_path, sizeof(canary_path));

    unlink(canary_path);

    int fd = open(canary_path, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600);
    if (fd < 0) return RICO_PROBE_ERR_FAILED;
    const char *entry = "[HKCU\\Software\\Rric00Test]\nCanary=1\n";
    ssize_t w = write(fd, entry, strlen(entry));
    (void)w;
    close(fd);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"canary_key_file\":\"%s\",\"verdict\":\"REGISTRY_CANARY_STAGED\",\"status\":\"EVALUATED\"}",
             canary_path);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Registry configuration canary staged with O_NOFOLLOW immunity");
    return RICO_PROBE_OK;
#endif
}

static int probe_t1112_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "registry_modification_canary", "reg-key-canary", ctx->telemetry_json);
}

static int probe_t1112_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if !defined(_WIN32)
    char canary_path[256];
    get_t1112_canary_path(canary_path, sizeof(canary_path));
    unlink(canary_path);
#endif
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1112_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if !defined(_WIN32)
    char canary_path[256];
    get_t1112_canary_path(canary_path, sizeof(canary_path));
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

const rico_probe_def_t g_probe_t1112 = {
    .plugin_id           = "plugin-mitre-t1112-modify-registry",
    .name                = "Registry Modification Canary Probe",
    .technique_id        = "T1112",
    .tactic              = "defense_evasion",
    .description         = "Audits user registry hive on Windows, or stages canary with O_NOFOLLOW symlink immunity on Linux",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1112_pre_check,
    .execute             = probe_t1112_execute,
    .gather_evidence     = probe_t1112_gather_evidence,
    .cleanup             = probe_t1112_cleanup,
    .verify_zero_residue = probe_t1112_verify_zero_residue,
};
