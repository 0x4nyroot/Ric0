/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1053.007 - Container Orchestration Lifecycle Hooks Audit Probe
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

static int probe_t1053_007_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1053_007_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\cexecsvc");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1053.007\","
             "\"cexecsvc_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1053.007 Windows container exec service audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/containers/oci/hooks.d", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/kubernetes/manifests", &p2_exists, &p2_blocked);

    int oci_hooks = 0, oci_writable = 0, kube_manifests = 0, kube_writable = 0;
    (void)rico_probe_scan_dir_directive("/etc/containers/oci/hooks.d", "hook", &oci_hooks, &oci_writable, NULL, NULL, 0);
    (void)rico_probe_scan_dir_directive("/etc/kubernetes/manifests", "containers", &kube_manifests, &kube_writable, NULL, NULL, 0);

    bool docker_sock_rw = (access("/var/run/docker.sock", W_OK) == 0);
    bool containerd_sock_rw = (access("/run/containerd/containerd.sock", W_OK) == 0);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || oci_writable > 0 || kube_writable > 0 || docker_sock_rw || containerd_sock_rw)
        ? "CONTAINER_HOOK_OR_RUNTIME_SOCKET_EXPOSED"
        : "CONTAINER_LIFECYCLE_HOOKS_HARDENED";

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1053.007\",\"oci_hook_files\":%d,\"oci_hooks_writable\":%d,"
             "\"kube_manifests\":%d,\"kube_manifests_writable\":%d,"
             "\"docker_sock_writable\":%s,\"containerd_sock_writable\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             oci_hooks, oci_writable, kube_manifests, kube_writable,
             docker_sock_rw ? "true" : "false", containerd_sock_rw ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1053.007 container lifecycle hooks audit (oci=%d, kube=%d, docker_sock_rw=%s): %s",
             oci_hooks, kube_manifests, docker_sock_rw ? "true" : "false", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1053_007_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "container_hooks_audit", "t1053-007-hooks-audit", ctx->telemetry_json);
}

static int probe_t1053_007_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1053_007_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1053_007 = {
    .plugin_id           = "plugin-mitre-t1053-007-container-hooks",
    .name                = "Container Orchestration Lifecycle Hooks Audit Probe",
    .technique_id        = "T1053.007",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing OCI runtime hook directories and Kubernetes static pod manifest paths for write protection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1053_007_pre_check,
    .execute             = probe_t1053_007_execute,
    .gather_evidence     = probe_t1053_007_gather_evidence,
    .cleanup             = probe_t1053_007_cleanup,
    .verify_zero_residue = probe_t1053_007_verify_zero_residue,
};
