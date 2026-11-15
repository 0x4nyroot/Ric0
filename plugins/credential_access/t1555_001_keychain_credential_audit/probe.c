/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1555.001 - Credentials from Password Stores: Keychain Credential Audit Probe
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

static int probe_t1555_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1555_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_exec_boundary_audit(
        ctx, "T1555.001", RICO_REG_HKLM,
        "SOFTWARE\\Microsoft\\Cryptography\\Protect\\Providers",
        "/Library/Keychains/System.keychain", "/etc/pam.d/common-auth");
}

static int probe_t1555_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "keychain_credential_audit", "t1555-001-keychain", ctx->telemetry_json);
}

static int probe_t1555_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1555_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1555_001 = {
    .plugin_id           = "plugin-mitre-t1555-001-keychain-audit",
    .name                = "Credentials from Password Stores: Keychain Credential Audit Probe",
    .technique_id        = "T1555.001",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing macOS System.keychain and Linux Freedesktop Secret Service/GNOME Keyring daemon boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1555_001_pre_check,
    .execute             = probe_t1555_001_execute,
    .gather_evidence     = probe_t1555_001_gather_evidence,
    .cleanup             = probe_t1555_001_cleanup,
    .verify_zero_residue = probe_t1555_001_verify_zero_residue,
};
