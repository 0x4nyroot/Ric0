/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1195.002 - Software Supply Chain Package Integrity Audit Probe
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

static int probe_t1195_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1195_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool unsigned_repo_detected = false;
    bool apt_trusted_key_dir = (access("/etc/apt/trusted.gpg.d", R_OK) == 0);

    /* Check apt sources for dangerous [trusted=yes] flag */
    FILE *f = fopen("/etc/apt/sources.list", "r");
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            if (line[0] == '#') continue;
            if (strstr(line, "trusted=yes")) {
                unsigned_repo_detected = true;
                break;
            }
        }
        fclose(f);
    }

    const char *verdict = unsigned_repo_detected ? "SUPPLY_CHAIN_UNTRUSTED_REPO_DETECTED" : "SUPPLY_CHAIN_SIGNATURE_ENFORCED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"trusted_yes_repo_detected\":%s,\"apt_keyring_active\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             unsigned_repo_detected ? "true" : "false", apt_trusted_key_dir ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Supply chain package integrity audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1195_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "supply_chain_evidence", "t1195-002-package-audit", ctx->telemetry_json);
}

static int probe_t1195_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1195_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1195_002 = {
    .plugin_id           = "plugin-mitre-t1195-002-supply-chain-integrity",
    .name                = "Software Supply Chain Package Integrity Audit Probe",
    .technique_id        = "T1195.002",
    .tactic              = "initial_access",
    .description         = "In-memory atomic probe auditing package manager repository signature enforcement and untrusted repo flags",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1195_002_pre_check,
    .execute             = probe_t1195_002_execute,
    .gather_evidence     = probe_t1195_002_gather_evidence,
    .cleanup             = probe_t1195_002_cleanup,
    .verify_zero_residue = probe_t1195_002_verify_zero_residue,
};
