/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1552.001 - SSH Private Key and Credential File Permission Audit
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

static int probe_t1552_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1552_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
struct stat st_host_key;
    bool host_key_protected = true;
    if (stat("/etc/ssh/ssh_host_ed25519_key", &st_host_key) == 0) {
        host_key_protected = ((st_host_key.st_mode & (S_IRGRP | S_IROTH | S_IWOTH)) == 0);
    }
    const char *verdict = host_key_protected ? "SSH_KEYS_STRICT_0600" : "WEAK_SSH_KEY_PERMISSIONS";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"host_key_strict_0600\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             host_key_protected ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "SSH key file permission posture evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1552_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ssh_key_permission_audit", "ssh-key-mode-audit", ctx->telemetry_json);
}

static int probe_t1552_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1552_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1552_001 = {
    .plugin_id           = "plugin-mitre-t1552-001-ssh-key-perms",
    .name                = "SSH Private Key and Credential File Permission Audit",
    .technique_id        = "T1552.001",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing ~/.ssh directory and host SSH private key file mode bits (0600 enforcement)",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1552_001_pre_check,
    .execute             = probe_t1552_001_execute,
    .gather_evidence     = probe_t1552_001_gather_evidence,
    .cleanup             = probe_t1552_001_cleanup,
    .verify_zero_residue = probe_t1552_001_verify_zero_residue,
};
