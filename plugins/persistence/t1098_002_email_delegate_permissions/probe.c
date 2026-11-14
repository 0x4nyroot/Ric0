/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1098.002 - Additional Email Delegate and Alias Forwarding Boundary Probe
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

static int probe_t1098_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1098_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1098.002", RICO_REG_HKCU,
        "Software\\Policies\\Microsoft\\Office\\16.0\\Outlook\\Security",
        "/etc/aliases", "/etc/postfix/main.cf");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/aliases", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/postfix/main.cf", &p2_exists, &p2_blocked);

    bool pipe_alias_detected = false;
    char alias_buf[4096];
    size_t alias_len = 0;
    if (rico_probe_read_text_bounded("/etc/aliases", alias_buf, sizeof(alias_buf), &alias_len) == 0 && alias_len > 0) {
        if (strchr(alias_buf, '|') != NULL) {
            pipe_alias_detected = true;
        }
    }
    rico_probe_secure_zero(alias_buf, sizeof(alias_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1098.002\",\"aliases_status\":\"%s\",\"postfix_status\":\"%s\","
             "\"pipe_alias_present\":%s,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             pipe_alias_detected ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1098.002 Email delegate / MTA alias boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1098_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "email_delegate_alias_audit", "t1098-002-email-delegates", ctx->telemetry_json);
}

static int probe_t1098_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1098_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1098_002 = {
    .plugin_id           = "plugin-mitre-t1098-002-email-delegates",
    .name                = "Additional Email Delegate and Alias Forwarding Boundary Probe",
    .technique_id        = "T1098.002",
    .tactic              = "persistence",
    .description         = "In-memory atomic probe auditing /etc/aliases and /etc/postfix/main.cf for unauthorized delegate forwarding or command pipe rules",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1098_002_pre_check,
    .execute             = probe_t1098_002_execute,
    .gather_evidence     = probe_t1098_002_gather_evidence,
    .cleanup             = probe_t1098_002_cleanup,
    .verify_zero_residue = probe_t1098_002_verify_zero_residue,
};
