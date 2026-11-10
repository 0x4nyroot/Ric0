/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1562.002 - Disable Windows / Linux Event Logging Audit Probe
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

static int probe_t1562_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1562_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool journal_running = (access("/run/systemd/journal/socket", F_OK) == 0);
    bool syslog_running = (access("/dev/log", F_OK) == 0);
    bool journal_write_protected = (access("/run/systemd/journal/socket", W_OK) != 0);

    const char *verdict = (journal_running || syslog_running) ?
                          "LOGGING_PIPELINE_ACTIVE" : "LOGGING_PIPELINE_INACTIVE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"journald_socket\":%s,\"syslog_socket\":%s,\"unprivileged_tamper_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             journal_running ? "true" : "false", syslog_running ? "true" : "false",
             journal_write_protected ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "System event logging daemon audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1562_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "event_logging_evidence", "t1562-002-logging-audit", ctx->telemetry_json);
}

static int probe_t1562_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1562_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1562_002 = {
    .plugin_id           = "plugin-mitre-t1562-002-disable-windows-event-logging",
    .name                = "Disable Windows Event Logging Audit Probe",
    .technique_id        = "T1562.002",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing system event logging socket status and unprivileged tampering protection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1562_002_pre_check,
    .execute             = probe_t1562_002_execute,
    .gather_evidence     = probe_t1562_002_gather_evidence,
    .cleanup             = probe_t1562_002_cleanup,
    .verify_zero_residue = probe_t1562_002_verify_zero_residue,
};
