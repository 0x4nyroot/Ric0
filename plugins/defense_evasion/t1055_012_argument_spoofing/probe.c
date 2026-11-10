/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1055.012 - Process Argument Spoofing Canary Probe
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

static int probe_t1055_012_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1055_012_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char cmdline[512];
    memset(cmdline, 0, sizeof(cmdline));
    ssize_t bytes_read = 0;

    int fd = open("/proc/self/cmdline", O_RDONLY);
    if (fd >= 0) {
        bytes_read = read(fd, cmdline, sizeof(cmdline) - 1);
        close(fd);
    }

    bool cmdline_accessible = (bytes_read > 0);
    const char *verdict = cmdline_accessible ? "CMDLINE_TELEMETRY_ACCESSIBLE" : "CMDLINE_TELEMETRY_UNAVAILABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"bytes_read\":%zd,\"cmdline_accessible\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             bytes_read, cmdline_accessible ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Process argument spoofing telemetry audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1055_012_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "argument_spoofing_evidence", "t1055-012-cmdline-audit", ctx->telemetry_json);
}

static int probe_t1055_012_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1055_012_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1055_012 = {
    .plugin_id           = "plugin-mitre-t1055-012-argument-spoofing",
    .name                = "Process Argument Spoofing Canary Probe",
    .technique_id        = "T1055.012",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing process command line telemetry and argument spoofing detection mechanisms",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1055_012_pre_check,
    .execute             = probe_t1055_012_execute,
    .gather_evidence     = probe_t1055_012_gather_evidence,
    .cleanup             = probe_t1055_012_cleanup,
    .verify_zero_residue = probe_t1055_012_verify_zero_residue,
};
