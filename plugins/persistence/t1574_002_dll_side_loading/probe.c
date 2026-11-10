/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1574.002 - DLL Side-Loading Vulnerability Audit Probe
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

static int probe_t1574_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1574_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    const char *path_env = getenv("PATH");
    int writable_dirs = 0;
    int checked_dirs = 0;

    if (path_env) {
        char path_copy[1024];
        strncpy(path_copy, path_env, sizeof(path_copy) - 1);
        path_copy[sizeof(path_copy) - 1] = '\0';

        char *token = strtok(path_copy, ":;");
        while (token && checked_dirs < 16) {
            checked_dirs++;
            if (access(token, W_OK) == 0) {
                writable_dirs++;
            }
            token = strtok(NULL, ":;");
        }
        memset(path_copy, 0, sizeof(path_copy));
    }

    const char *verdict = (writable_dirs == 0) ? "PATH_DIRS_WRITE_PROTECTED" : "WRITABLE_PATH_DIR_DETECTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"checked_dirs\":%d,\"writable_dirs\":%d,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             checked_dirs, writable_dirs, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "DLL side-loading path audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1574_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "dll_sideloading_evidence", "path-acl-audit", ctx->telemetry_json);
}

static int probe_t1574_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1574_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1574_002 = {
    .plugin_id           = "plugin-mitre-t1574-002-dll-sideloading",
    .name                = "DLL Side-Loading Vulnerability Audit Probe",
    .technique_id        = "T1574.002",
    .tactic              = "persistence",
    .description         = "In-memory atomic probe auditing PATH environment directories for unprivileged write permissions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1574_002_pre_check,
    .execute             = probe_t1574_002_execute,
    .gather_evidence     = probe_t1574_002_gather_evidence,
    .cleanup             = probe_t1574_002_cleanup,
    .verify_zero_residue = probe_t1574_002_verify_zero_residue,
};
