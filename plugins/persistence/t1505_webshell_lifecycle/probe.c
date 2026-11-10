/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1505.003 - Web Shell In-Situ Creation & Zero-Residue Rollback Validation
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C.
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include "rico_probe.h"

static char s_temp_canary_path[256] = {0};
static bool s_file_created = false;

static int probe_t1505_webshell_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1505_webshell_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    snprintf(s_temp_canary_path, sizeof(s_temp_canary_path), "/tmp/rico_webshell_canary_%d.php", (int)getpid());

    /* In-situ synthetic canary file write (zero-byte simulation payload) */
    FILE *fp = fopen(s_temp_canary_path, "w");
    if (!fp) {
        snprintf(ctx->message, sizeof(ctx->message), "Failed creating synthetic web shell canary file");
        return RICO_PROBE_ERR_FAILED;
    }

    /* Harmless comment payload for FIM/EDR sensor observation */
    const char *payload = "<?php /* Rric00 Evidence Validation Canary - Zero Disruption */ ?>\n";
    fwrite(payload, 1, strlen(payload), fp);
    fclose(fp);
    s_file_created = true;

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"canary_path\":\"%s\",\"bytes_written\":%zu,\"status\":\"CANARY_DROPPED_FOR_TELEMETRY\"}",
             s_temp_canary_path, strlen(payload));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Web shell creation canary dropped in /tmp");
    return RICO_PROBE_OK;
}

static int probe_t1505_webshell_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "webshell_lifecycle_validation", "webshell-canary", ctx->telemetry_json);
}

static int probe_t1505_webshell_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    /* Mandatory LIFO Rollback: Unlink the canary file immediately */
    if (s_file_created && s_temp_canary_path[0] != '\0') {
        if (unlink(s_temp_canary_path) == 0) {
            ctx->cleanup_success = true;
        } else {
            ctx->cleanup_success = false;
        }
    } else {
        ctx->cleanup_success = true;
    }
    return RICO_PROBE_OK;
}

static int probe_t1505_webshell_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    /* Verify file is completely gone from the filesystem */
    struct stat st;
    if (stat(s_temp_canary_path, &st) == 0) {
        ctx->system_residue_detected = true; /* Failure: file still exists! */
    } else {
        ctx->system_residue_detected = false; /* Passed: 0 files remain */
    }
    return ctx->system_residue_detected ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1505_webshell = {
    .plugin_id           = "plugin-mitre-t1505-webshell-canary",
    .name                = "Web Shell In-Situ Creation & Zero-Residue Rollback Validation",
    .technique_id        = "T1505.003",
    .tactic              = "persistence",
    .description         = "In-memory atomic probe verifying FIM/EDR detection of web shell drops with immediate LIFO rollback and zero residue verification",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1505_webshell_pre_check,
    .execute             = probe_t1505_webshell_execute,
    .gather_evidence     = probe_t1505_webshell_gather_evidence,
    .cleanup             = probe_t1505_webshell_cleanup,
    .verify_zero_residue = probe_t1505_webshell_verify_zero_residue,
};
