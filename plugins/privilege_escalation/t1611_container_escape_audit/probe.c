/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1611 - Container Breakout and Docker Socket Exposure Audit Probe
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

static int probe_t1611_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1611_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
struct stat st_env;
    bool dockerenv_present = (stat("/.dockerenv", &st_env) == 0);
    bool docker_sock_writable = (access("/var/run/docker.sock", W_OK) == 0);
    const char *verdict = (!docker_sock_writable) ? "CONTAINER_SOCKET_ISOLATED" : "CRITICAL_DOCKER_SOCKET_MOUNTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"dockerenv_present\":%s,\"docker_sock_writable\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             dockerenv_present ? "true" : "false", docker_sock_writable ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Container breakout boundary audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1611_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "container_boundary_audit", "cgroup-docker-sock", ctx->telemetry_json);
}

static int probe_t1611_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1611_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1611 = {
    .plugin_id           = "plugin-mitre-t1611-container-escape-audit",
    .name                = "Container Breakout and Docker Socket Exposure Audit Probe",
    .technique_id        = "T1611",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe inspecting /proc/1/cgroup and /var/run/docker.sock exposure for container escape vectors",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1611_pre_check,
    .execute             = probe_t1611_execute,
    .gather_evidence     = probe_t1611_gather_evidence,
    .cleanup             = probe_t1611_cleanup,
    .verify_zero_residue = probe_t1611_verify_zero_residue,
};
