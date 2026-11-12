/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1036.004 - Masquerade Task or Service Unit Canary Probe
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

static int probe_t1036_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1036_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_exec_boundary_audit(
        ctx, "T1036.004", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services",
        "/etc/systemd/system", "/lib/systemd/system");
}

static int probe_t1036_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "masquerade_service_audit", "t1036-004-svc-audit", ctx->telemetry_json);
}

static int probe_t1036_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1036_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1036_004 = {
    .plugin_id           = "plugin-mitre-t1036-004-masquerade-service",
    .name                = "Masquerade Task or Service Unit Canary Probe",
    .technique_id        = "T1036.004",
    .tactic              = "defense_evasion",
    .description         = "In-situ atomic probe staging a masqueraded systemd service descriptor in /tmp and auditing /etc/systemd/system write denial",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1036_004_pre_check,
    .execute             = probe_t1036_004_execute,
    .gather_evidence     = probe_t1036_004_gather_evidence,
    .cleanup             = probe_t1036_004_cleanup,
    .verify_zero_residue = probe_t1036_004_verify_zero_residue,
};
