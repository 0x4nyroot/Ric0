/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1574.007 - PATH Environment Variable Interception Audit Probe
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

static int probe_t1574_007_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1574_007_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx,
        "T1574.007",
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
        NULL,
        NULL
    );
#else
    const char *path_env = getenv("PATH");
    bool env_present = (path_env != NULL && path_env[0] != '\0');
    int path_entries = 0;
    int insecure_entries = 0;
    if (env_present) {
        char copy[2048];
        snprintf(copy, sizeof(copy), "%s", path_env);
        char *seg = copy;
        while (seg != NULL && path_entries < 64) {
            char *colon = strchr(seg, ':');
            if (colon) *colon = '\0';
            path_entries++;
            if (seg[0] == '\0' || strcmp(seg, ".") == 0) {
                insecure_entries++;
            } else {
                bool ex = false, blk = false;
                if (rico_probe_audit_path(seg, &ex, &blk) == RICO_PATH_WRITABLE) {
                    insecure_entries++;
                }
            }
            seg = colon ? (colon + 1) : NULL;
        }
        rico_probe_secure_zero(copy, sizeof(copy));
    }

    bool p1_exists = false, p1_blocked = false;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/usr/local/bin", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = false;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/bin", &p2_exists, &p2_blocked);
    const char *verdict = (insecure_entries > 0 || st1 == RICO_PATH_WRITABLE || st2 == RICO_PATH_WRITABLE)
        ? "PATH_INTERCEPTION_EXPOSED"
        : "ENV_AND_DAC_PROTECTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1574.007\",\"env_present\":%s,\"path_entries\":%d,\"insecure_path_entries\":%d,\"usr_local_bin_status\":\"%s\",\"usr_bin_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             env_present ? "true" : "false",
             path_entries,
             insecure_entries,
             rico_probe_path_status_str(st1),
             rico_probe_path_status_str(st2),
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1574.007 PATH interception audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1574_007_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "path_interception_audit", "t1574-007-path-audit", ctx->telemetry_json);
}

static int probe_t1574_007_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1574_007_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1574_007 = {
    .plugin_id           = "plugin-mitre-t1574-007-path-interception",
    .name                = "PATH Environment Variable Interception Audit Probe",
    .technique_id        = "T1574.007",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe inspecting PATH directories for world-writable or relative entries and system bin DACLs",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1574_007_pre_check,
    .execute             = probe_t1574_007_execute,
    .gather_evidence     = probe_t1574_007_gather_evidence,
    .cleanup             = probe_t1574_007_cleanup,
    .verify_zero_residue = probe_t1574_007_verify_zero_residue,
};
