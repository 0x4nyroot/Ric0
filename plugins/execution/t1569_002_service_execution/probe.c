/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1569.002 - Service Control Socket Execution Privilege Audit Probe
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

static int probe_t1569_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1569_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
bool private_sock_blocked = (access("/run/systemd/private", W_OK) != 0);
    const char *verdict = private_sock_blocked ? "SERVICE_CONTROL_SOCKET_PROTECTED" : "SERVICE_CONTROL_SOCKET_WRITABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"systemd_private_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             private_sock_blocked ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Service execution control socket guard evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1569_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "service_exec_guard_audit", "systemd-private-sock", ctx->telemetry_json);
}

static int probe_t1569_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1569_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1569_002 = {
    .plugin_id           = "plugin-mitre-t1569-002-service-exec-audit",
    .name                = "Service Control Socket Execution Privilege Audit Probe",
    .technique_id        = "T1569.002",
    .tactic              = "execution",
    .description         = "In-memory atomic probe verifying unprivileged access denial on /run/systemd/private service control socket",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1569_002_pre_check,
    .execute             = probe_t1569_002_execute,
    .gather_evidence     = probe_t1569_002_gather_evidence,
    .cleanup             = probe_t1569_002_cleanup,
    .verify_zero_residue = probe_t1569_002_verify_zero_residue,
};
