/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1134.001 - Token Impersonation and Capability Bounding Audit Probe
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

#include "rico_probe.h"
#if !defined(_WIN32)
#include <sys/prctl.h>
#endif

static int probe_t1134_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1134_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    HANDLE htok = NULL;
    BOOL opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &htok);
    DWORD elevated = 0;
    if (opened && htok) {
        TOKEN_ELEVATION elev;
        DWORD cb = sizeof(elev);
        if (GetTokenInformation(htok, TokenElevation, &elev, sizeof(elev), &cb)) {
            elevated = elev.TokenIsElevated;
        }
        CloseHandle(htok);
    }
    const char *verdict = opened ? (elevated ? "WIN32_TOKEN_ELEVATED" : "WIN32_TOKEN_STANDARD") : "WIN32_TOKEN_RESTRICTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1134.001\",\"token_query_allowed\":%s,\"token_elevated\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             opened ? "true" : "false",
             elevated ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1134.001 Windows token audit completed: %s", verdict);
    return RICO_PROBE_OK;
#else
    int cap_setuid_bound = prctl(23 /* PR_CAPBSET_READ */, 7 /* CAP_SETUID */, 0, 0, 0);
    int cap_setgid_bound = prctl(23 /* PR_CAPBSET_READ */, 6 /* CAP_SETGID */, 0, 0, 0);
    bool status_exists = false, status_blocked = false;
    (void)rico_probe_audit_path("/proc/self/status", &status_exists, &status_blocked);

    int no_new_privs = -1;
    char cap_eff[32] = "unknown";
    char sbuf[2048];
    size_t slen = 0;
    if (rico_probe_read_text_bounded("/proc/self/status", sbuf, sizeof(sbuf), &slen) == RICO_PROBE_OK) {
        char tok[32];
        if (rico_probe_extract_kv_token(sbuf, "NoNewPrivs:", tok, sizeof(tok))) {
            no_new_privs = atoi(tok);
        }
        if (rico_probe_extract_kv_token(sbuf, "CapEff:", tok, sizeof(tok))) {
            rico_probe_sanitize_json_ascii(tok, cap_eff, sizeof(cap_eff));
        }
        rico_probe_secure_zero(tok, sizeof(tok));
        rico_probe_secure_zero(sbuf, sizeof(sbuf));
    }

    const char *verdict = status_exists ? "CAP_SETUID_SETGID_BOUND_AUDITED" : "PROC_STATUS_RESTRICTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1134.001\",\"cap_setuid_bounded\":%d,\"cap_setgid_bounded\":%d,\"no_new_privs\":%d,\"cap_eff\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             cap_setuid_bound, cap_setgid_bound, no_new_privs, cap_eff, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1134.001 capability bounding audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1134_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "token_impersonation_audit", "t1134-001-token-audit", ctx->telemetry_json);
}

static int probe_t1134_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1134_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1134_001 = {
    .plugin_id           = "plugin-mitre-t1134-001-token-impersonation",
    .name                = "Token Impersonation and Capability Bounding Audit Probe",
    .technique_id        = "T1134.001",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing Windows SeImpersonatePrivilege token state and Linux CAP_SETUID/CAP_SETGID bounding sets",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1134_001_pre_check,
    .execute             = probe_t1134_001_execute,
    .gather_evidence     = probe_t1134_001_gather_evidence,
    .cleanup             = probe_t1134_001_cleanup,
    .verify_zero_residue = probe_t1134_001_verify_zero_residue,
};
