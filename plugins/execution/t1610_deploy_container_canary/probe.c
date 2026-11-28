/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1610 - Deploy Container Socket DAC and Admission Boundary Probe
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

static int probe_t1610_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1610_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
        char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\cexecsvc", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/run/docker.sock", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/run/containerd/containerd.sock", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1610", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1610", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/run/docker.sock", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/run/containerd/containerd.sock", &p2_exists, &p2_blocked);

    bool docker_rw = (p1_exists && access("/var/run/docker.sock", R_OK | W_OK) == 0);
    bool containerd_rw = (p2_exists && access("/run/containerd/containerd.sock", R_OK | W_OK) == 0);
    char runtime_bin[256] = {0};
    const char *rt_cands[] = { "docker", "podman", "ctr", "nerdctl" };
    bool rt_cli = (rico_probe_check_bin_in_path(rt_cands, 4, runtime_bin, sizeof(runtime_bin)) == 0);

    const char *verdict = (docker_rw || containerd_rw)
        ? "CONTAINER_DAEMON_SOCKET_ACCESSIBLE"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1152];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1610\",\"docker_sock_status\":\"%s\",\"containerd_sock_status\":\"%s\","
             "\"docker_sock_rw\":%s,\"containerd_sock_rw\":%s,\"container_cli_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             docker_rw ? "true" : "false", containerd_rw ? "true" : "false",
             rt_cli ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1610 Deploy container socket boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1610_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "deploy_container_socket_audit", "t1610-deploy-container", ctx->telemetry_json);
}

static int probe_t1610_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1610_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1610 = {
    .plugin_id           = "plugin-mitre-t1610-deploy-container-audit",
    .name                = "Deploy Container Socket DAC and Admission Boundary Probe",
    .technique_id        = "T1610",
    .tactic              = "execution",
    .description         = "In-memory atomic probe auditing /var/run/docker.sock and /run/containerd/containerd.sock DAC boundaries against unprivileged container deployment",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1610_pre_check,
    .execute             = probe_t1610_execute,
    .gather_evidence     = probe_t1610_gather_evidence,
    .cleanup             = probe_t1610_cleanup,
    .verify_zero_residue = probe_t1610_verify_zero_residue,
};
