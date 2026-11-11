/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1546.015 - COM Hijacking InprocServer32 Canary Probe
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
static void get_t1546_015_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/rico_t1546_015_com_canary_%d.clsid", (int)getpid());
}
#endif

static int probe_t1546_015_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_015_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    HKEY hkey = NULL;
    LONG res = RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID", 0, KEY_READ, &hkey);
    bool clsid_accessible = (res == ERROR_SUCCESS);
    if (clsid_accessible) RegCloseKey(hkey);
    const char *verdict = clsid_accessible ? "COM_USER_CLSID_ACCESSIBLE" : "COM_USER_CLSID_RESTRICTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"clsid_accessible\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             clsid_accessible ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "COM hijacking CLSID hive evaluated: %s", verdict);
    return RICO_PROBE_OK;
#else
    char canary_path[256];
    get_t1546_015_canary_path(canary_path, sizeof(canary_path));

    unlink(canary_path);

    bool canary_created = false;
    int fd = open(canary_path, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600);
    if (fd >= 0) {
        const char *clsid_entry = "[HKEY_CURRENT_USER\\Software\\Classes\\CLSID\\{00000000-0000-0000-0000-000000000001}\\InprocServer32]\n@=\"canary.dll\"\n";
        ssize_t w = write(fd, clsid_entry, strlen(clsid_entry));
        close(fd);
        canary_created = (w > 0);
    }

    const char *verdict = canary_created ? "COM_HIJACK_CANARY_STAGED" : "COM_HIJACK_CANARY_FAILED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"canary_file\":\"%s\",\"clsid_staged\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             canary_path, canary_created ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "COM hijacking canary evaluated: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1546_015_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "com_hijacking_canary_evidence", "com-clsid-canary", ctx->telemetry_json);
}

static int probe_t1546_015_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if !defined(_WIN32)
    char canary_path[256];
    get_t1546_015_canary_path(canary_path, sizeof(canary_path));
    unlink(canary_path);
#endif
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1546_015_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if !defined(_WIN32)
    char canary_path[256];
    get_t1546_015_canary_path(canary_path, sizeof(canary_path));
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

const rico_probe_def_t g_probe_t1546_015 = {
    .plugin_id           = "plugin-mitre-t1546-015-com-hijacking",
    .name                = "COM Hijacking InprocServer32 Canary Probe",
    .technique_id        = "T1546.015",
    .tactic              = "persistence",
    .description         = "Audits user CLSID registry hive on Windows, or tests staging with O_NOFOLLOW symlink immunity on Linux",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1546_015_pre_check,
    .execute             = probe_t1546_015_execute,
    .gather_evidence     = probe_t1546_015_gather_evidence,
    .cleanup             = probe_t1546_015_cleanup,
    .verify_zero_residue = probe_t1546_015_verify_zero_residue,
};
