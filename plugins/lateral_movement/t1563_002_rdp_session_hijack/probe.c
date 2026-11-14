/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1563.002 - RDP Session Hijacking Audit Probe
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
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "rico_probe.h"

static int probe_t1563_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1563_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool pts_writable = false;
    DIR *d = opendir("/dev/pts");
    int session_count = 0;
    if (d) {
        const struct dirent *dir;
        while ((dir = readdir(d)) != NULL) {
            if (dir->d_name[0] >= '0' && dir->d_name[0] <= '9') {
                session_count++;
                char path[300];
                snprintf(path, sizeof(path), "/dev/pts/%s", dir->d_name);
                if (access(path, W_OK) == 0) {
                    pts_writable = true;
                }
            }
        }
        closedir(d);
    }

    bool utmp_accessible = (access("/run/utmp", R_OK) == 0 || access("/var/run/utmp", R_OK) == 0);
    const char *verdict = pts_writable ? "SESSION_HIJACK_SURFACE_DETECTED" : "SESSION_ISOLATION_ENFORCED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"active_terminals\":%d,\"other_pts_writable\":%s,\"utmp_accessible\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             session_count, pts_writable ? "true" : "false", utmp_accessible ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "RDP/Interactive session hijacking audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1563_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "session_hijack_evidence", "rdp-session-pts-audit", ctx->telemetry_json);
}

static int probe_t1563_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1563_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1563_002 = {
    .plugin_id           = "plugin-mitre-t1563-002-rdp-session-hijack",
    .name                = "RDP Session Hijacking Audit Probe",
    .technique_id        = "T1563.002",
    .tactic              = "lateral_movement",
    .description         = "In-memory atomic probe auditing terminal session isolation and hijacking preconditions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1563_002_pre_check,
    .execute             = probe_t1563_002_execute,
    .gather_evidence     = probe_t1563_002_gather_evidence,
    .cleanup             = probe_t1563_002_cleanup,
    .verify_zero_residue = probe_t1563_002_verify_zero_residue,
};
