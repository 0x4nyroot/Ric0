/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1613 - Container and Resource Discovery Runtime Indicator Probe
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

static int probe_t1613_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1613_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1613", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\hns",
        "/.dockerenv", "/run/.containerenv");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/.dockerenv", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/run/.containerenv", &p2_exists, &p2_blocked);

    bool cgroup_container_detected = false;
    char cg_buf[1024];
    size_t cg_len = 0;
    if (rico_probe_read_text_bounded("/proc/1/cgroup", cg_buf, sizeof(cg_buf), &cg_len) == 0 && cg_len > 0) {
        if (strstr(cg_buf, "docker") != NULL || strstr(cg_buf, "kubepods") != NULL ||
            strstr(cg_buf, "containerd") != NULL) {
            cgroup_container_detected = true;
        }
    }
    rico_probe_secure_zero(cg_buf, sizeof(cg_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1613\",\"dockerenv_status\":\"%s\",\"containerenv_status\":\"%s\","
             "\"cgroup_container_detected\":%s,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             cgroup_container_detected ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1613 Container resource discovery audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1613_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "container_resource_discovery", "t1613-container-discovery", ctx->telemetry_json);
}

static int probe_t1613_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1613_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1613 = {
    .plugin_id           = "plugin-mitre-t1613-container-resource-discovery",
    .name                = "Container and Resource Discovery Runtime Indicator Probe",
    .technique_id        = "T1613",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe enumerating /.dockerenv, /run/.containerenv, and /proc/1/cgroup indicators for container discovery telemetry",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1613_pre_check,
    .execute             = probe_t1613_execute,
    .gather_evidence     = probe_t1613_gather_evidence,
    .cleanup             = probe_t1613_cleanup,
    .verify_zero_residue = probe_t1613_verify_zero_residue,
};
