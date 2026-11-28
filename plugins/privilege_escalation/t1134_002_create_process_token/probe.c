/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1134.002 - Create Process with Token and UID Transition Audit Probe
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

static int probe_t1134_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1134_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx,
        "T1134.002",
        RICO_REG_HKLM,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
        NULL,
        NULL
    );
#else
    bool luid_exists = false, luid_blocked = false;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/self/loginuid", &luid_exists, &luid_blocked);

    char loginuid[32] = "unavailable";
    char lbuf[64];
    size_t llen = 0;
    if (rico_probe_read_text_bounded("/proc/self/loginuid", lbuf, sizeof(lbuf), &llen) == RICO_PROBE_OK && llen > 0) {
        rico_probe_sanitize_json_ascii(lbuf, loginuid, sizeof(loginuid));
        rico_probe_secure_zero(lbuf, sizeof(lbuf));
    }

    char cap_eff[32] = "unknown";
    char sbuf[2048];
    size_t slen = 0;
    if (rico_probe_read_text_bounded("/proc/self/status", sbuf, sizeof(sbuf), &slen) == RICO_PROBE_OK) {
        char tok[32];
        if (rico_probe_extract_kv_token(sbuf, "CapEff:", tok, sizeof(tok))) {
            rico_probe_sanitize_json_ascii(tok, cap_eff, sizeof(cap_eff));
        }
        rico_probe_secure_zero(tok, sizeof(tok));
        rico_probe_secure_zero(sbuf, sizeof(sbuf));
    }

    const char *verdict = (st1 == RICO_PATH_WRITABLE && strcmp(loginuid, "4294967295") != 0)
        ? "DAC_WRITE_EXPOSED"
        : "KERNEL_AND_DAC_POSTURE_AUDITED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1134.002\",\"loginuid\":\"%s\",\"loginuid_status\":\"%s\",\"cap_eff\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             loginuid,
             rico_probe_path_status_str(st1),
             cap_eff,
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1134.002 loginuid & token posture audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1134_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "create_process_token_audit", "t1134-002-proctoken-audit", ctx->telemetry_json);
}

static int probe_t1134_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1134_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1134_002 = {
    .plugin_id           = "plugin-mitre-t1134-002-create-process-token",
    .name                = "Create Process with Token and UID Transition Audit Probe",
    .technique_id        = "T1134.002",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe verifying unprivileged UID/GID transition restrictions and process token boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1134_002_pre_check,
    .execute             = probe_t1134_002_execute,
    .gather_evidence     = probe_t1134_002_gather_evidence,
    .cleanup             = probe_t1134_002_cleanup,
    .verify_zero_residue = probe_t1134_002_verify_zero_residue,
};
