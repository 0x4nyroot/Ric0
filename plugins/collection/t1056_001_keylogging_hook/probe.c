/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1056.001 - Keylogging Hook Detection Canary Probe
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

#include "rico_probe.h"

static int probe_t1056_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1056_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool input_readable = false;
    int event_device_count = 0;

    DIR *d = opendir("/dev/input");
    if (d) {
        const struct dirent *dir;
        while ((dir = readdir(d)) != NULL) {
            if (strncmp(dir->d_name, "event", 5) == 0) {
                event_device_count++;
                char dev_path[300];
                snprintf(dev_path, sizeof(dev_path), "/dev/input/%s", dir->d_name);
                if (access(dev_path, R_OK) == 0) {
                    input_readable = true;
                }
            }
        }
        closedir(d);
    }

    const char *verdict = input_readable ? "KEYLOGGING_INTERFACE_EXPOSED" : "KEYLOGGING_DEVICE_ISOLATED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"event_device_count\":%d,\"unprivileged_read_allowed\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             event_device_count, input_readable ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Keylogging hook and raw input audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1056_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "keylogging_evidence", "t1056-001-input-audit", ctx->telemetry_json);
}

static int probe_t1056_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1056_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1056_001 = {
    .plugin_id           = "plugin-mitre-t1056-001-keylogging-hook",
    .name                = "Keylogging Hook Detection Canary Probe",
    .technique_id        = "T1056.001",
    .tactic              = "collection",
    .description         = "In-memory atomic probe auditing unprivileged access to raw input event devices (/dev/input/event*)",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1056_001_pre_check,
    .execute             = probe_t1056_001_execute,
    .gather_evidence     = probe_t1056_001_gather_evidence,
    .cleanup             = probe_t1056_001_cleanup,
    .verify_zero_residue = probe_t1056_001_verify_zero_residue,
};
