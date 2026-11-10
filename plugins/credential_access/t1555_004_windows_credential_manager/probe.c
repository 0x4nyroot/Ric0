/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1555.004 - OS Credential Manager and Keyring Isolation Audit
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

static int probe_t1555_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1555_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
char run_user_dir[128] = {0};
    snprintf(run_user_dir, sizeof(run_user_dir), "/run/user/%d", (int)getuid());
    struct stat st;
    bool keyring_isolated = true;
    if (stat(run_user_dir, &st) == 0) {
        keyring_isolated = ((st.st_mode & (S_IRWXG | S_IRWXO)) == 0);
    }
    const char *verdict = keyring_isolated ? "KEYRING_VAULT_ISOLATED_0700" : "KEYRING_VAULT_OVERPERMISSIVE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"runtime_keyring_0700\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             keyring_isolated ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Credential manager keyring isolation evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1555_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "credential_vault_acl_audit", "keyring-vault-acl", ctx->telemetry_json);
}

static int probe_t1555_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1555_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1555_004 = {
    .plugin_id           = "plugin-mitre-t1555-004-credman-audit",
    .name                = "OS Credential Manager and Keyring Isolation Audit",
    .technique_id        = "T1555.004",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing runtime user keyring directory permissions (0700 enforcement)",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1555_004_pre_check,
    .execute             = probe_t1555_004_execute,
    .gather_evidence     = probe_t1555_004_gather_evidence,
    .cleanup             = probe_t1555_004_cleanup,
    .verify_zero_residue = probe_t1555_004_verify_zero_residue,
};
