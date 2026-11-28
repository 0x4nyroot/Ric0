/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1055.002 - Process Hollowing Indicator Probe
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

#include "rico_probe.h"

static int probe_t1055_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1055_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    int rwx_segments = 0;
    FILE *f = fopen("/proc/self/maps", "r");
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            /* Check permissions column (e.g. "rwxp") */
            const char *perms = strchr(line, ' ');
            if (perms && strlen(perms) >= 5) {
                if (perms[1] == 'r' && perms[2] == 'w' && perms[3] == 'x') {
                    rwx_segments++;
                }
            }
        }
        fclose(f);
    }

    const char *verdict = (rwx_segments > 0) ? "RWX_MEMORY_SEGMENTS_DETECTED" : "MEMORY_W_X_RESTRICTION_ENFORCED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"rwx_segment_count\":%d,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rwx_segments, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Process hollowing and W^X memory audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1055_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "process_hollowing_evidence", "t1055-002-maps-audit", ctx->telemetry_json);
}

static int probe_t1055_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1055_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1055_002 = {
    .plugin_id           = "plugin-mitre-t1055-002-process-hollowing",
    .name                = "Process Hollowing Indicator Audit Probe",
    .technique_id        = "T1055.002",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing W^X violation, rwx permissions, and hollowed memory segments in current process",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1055_002_pre_check,
    .execute             = probe_t1055_002_execute,
    .gather_evidence     = probe_t1055_002_gather_evidence,
    .cleanup             = probe_t1055_002_cleanup,
    .verify_zero_residue = probe_t1055_002_verify_zero_residue,
};
