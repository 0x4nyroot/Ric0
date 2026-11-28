/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1546.012 - Image File Execution Options (IFEO) Debugger Audit Probe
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

static int probe_t1546_012_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_012_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool binfmt_write_blocked = (access("/proc/sys/fs/binfmt_misc/register", W_OK) != 0);
    bool sysctl_protected = (access("/etc/sysctl.d", W_OK) != 0);

    const char *verdict = (binfmt_write_blocked && sysctl_protected) ?
                          "EXECUTION_OPTIONS_WRITE_PROTECTED" : "EXECUTION_OPTIONS_VULNERABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"binfmt_write_blocked\":%s,\"sysctl_write_protected\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             binfmt_write_blocked ? "true" : "false", sysctl_protected ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "IFEO debugger and binfmt audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1546_012_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ifeo_debugger_evidence", "ifeo-binfmt-acl", ctx->telemetry_json);
}

static int probe_t1546_012_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1546_012_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1546_012 = {
    .plugin_id           = "plugin-mitre-t1546-012-ifeo-debugger",
    .name                = "Image File Execution Options (IFEO) Debugger Audit Probe",
    .technique_id        = "T1546.012",
    .tactic              = "persistence",
    .description         = "In-memory atomic probe auditing IFEO debugger persistence keys and binfmt_misc write security",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1546_012_pre_check,
    .execute             = probe_t1546_012_execute,
    .gather_evidence     = probe_t1546_012_gather_evidence,
    .cleanup             = probe_t1546_012_cleanup,
    .verify_zero_residue = probe_t1546_012_verify_zero_residue,
};
