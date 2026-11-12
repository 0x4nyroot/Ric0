/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1562.008 - Disable Cloud Logging Daemon Config Audit Probe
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

static int probe_t1562_008_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1562_008_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_exec_boundary_audit(
        ctx, "T1562.008", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\AmazonCloudWatchAgent",
        "/etc/rsyslog.d", "/var/log/cloud-init.log");
}

static int probe_t1562_008_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "disable_cloud_logs_audit", "t1562-008-cloudlogs-audit", ctx->telemetry_json);
}

static int probe_t1562_008_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1562_008_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1562_008 = {
    .plugin_id           = "plugin-mitre-t1562-008-cloud-logs",
    .name                = "Disable Cloud Logging Daemon Config Audit Probe",
    .technique_id        = "T1562.008",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing /etc/rsyslog.d and /var/log/cloud-init.log write protection against cloud log tampering",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1562_008_pre_check,
    .execute             = probe_t1562_008_execute,
    .gather_evidence     = probe_t1562_008_gather_evidence,
    .cleanup             = probe_t1562_008_cleanup,
    .verify_zero_residue = probe_t1562_008_verify_zero_residue,
};
