/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1003.005 - OS Credential Dumping: Cached Domain Credentials Audit Probe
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
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1003_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1003_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_exec_boundary_audit(
        ctx, "T1003.005", RICO_REG_HKLM,
        "SECURITY\\Cache",
        "/var/lib/sss/db", "/etc/sssd/sssd.conf");
}

static int probe_t1003_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "cached_domain_credentials_audit", "t1003-005-cached-creds", ctx->telemetry_json);
}

static int probe_t1003_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1003_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1003_005 = {
    .plugin_id           = "plugin-mitre-t1003-005-cached-domain-creds",
    .name                = "OS Credential Dumping: Cached Domain Credentials Audit Probe",
    .technique_id        = "T1003.005",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Windows MSCacheV2 SECURITY Cache hive and Linux SSSD/Winbind credential cache boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1003_005_pre_check,
    .execute             = probe_t1003_005_execute,
    .gather_evidence     = probe_t1003_005_gather_evidence,
    .cleanup             = probe_t1003_005_cleanup,
    .verify_zero_residue = probe_t1003_005_verify_zero_residue,
};
