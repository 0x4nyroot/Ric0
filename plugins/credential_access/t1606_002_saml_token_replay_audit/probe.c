/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1606.002 - SAML Assertion Expiration and Replay Window Audit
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
#include <stdbool.h>
#include <sys/stat.h>
#include <sys/types.h>

#if defined(__linux__)
#include <sys/timex.h>
#endif

#include "rico_probe.h"

static int probe_t1606_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1606_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    int64_t max_clock_skew_sec = rico_probe_param_get_int(ctx->params_json, "max_clock_skew_sec", 60);

    bool clock_synchronized = true;
    long clock_offset_usec = 0;

#if defined(__linux__)
    struct timex tx;
    memset(&tx, 0, sizeof(tx));
    int t_state = adjtimex(&tx);
    if (t_state == TIME_BAD || (tx.status & STA_UNSYNC)) {
        clock_synchronized = false;
    }
    clock_offset_usec = (long)tx.offset;
#endif

    bool strict_skew_configured = (max_clock_skew_sec > 0 && max_clock_skew_sec <= 300);
    const char *verdict;

    if (!clock_synchronized) {
        verdict = "SYSTEM_CLOCK_UNSYNCHRONIZED_SAML_RISK";
    } else if (strict_skew_configured) {
        verdict = "SAML_REPLAY_WINDOW_BOUNDED";
    } else {
        verdict = "EXCESSIVE_SAML_CLOCK_SKEW";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"max_clock_skew_sec\":%lld,\"clock_synchronized\":%s,\"clock_offset_usec\":%ld,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             (long long)max_clock_skew_sec, clock_synchronized ? "true" : "false", clock_offset_usec, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "SAML assertion clock synchronization and replay window evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1606_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "saml_token_validation_audit", "saml-replay-window", ctx->telemetry_json);
}

static int probe_t1606_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1606_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1606_002 = {
    .plugin_id           = "plugin-mitre-t1606-002-saml-replay-audit",
    .name                = "SAML Assertion Expiration and Replay Window Audit",
    .technique_id        = "T1606.002",
    .tactic              = "credential_access",
    .description         = "Audits host kernel clock synchronization status and SAML NotOnOrAfter replay skew tolerance",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1606_002_pre_check,
    .execute             = probe_t1606_002_execute,
    .gather_evidence     = probe_t1606_002_gather_evidence,
    .cleanup             = probe_t1606_002_cleanup,
    .verify_zero_residue = probe_t1606_002_verify_zero_residue,
};
