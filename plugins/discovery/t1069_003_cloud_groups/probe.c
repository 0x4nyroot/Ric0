/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1069.003 - Cloud Groups and Kubernetes RBAC Namespace Discovery Probe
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

static int probe_t1069_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1069_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(RICO_REG_HKLM, "SOFTWARE\\Kubernetes");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1069.003\","
             "\"k8s_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1069.003 Windows cloud/k8s registry audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/run/secrets/kubernetes.io/serviceaccount/namespace", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/kubernetes/admin.conf", &p2_exists, &p2_blocked);

    char ns_buf[128] = {0};
    size_t ns_len = 0;
    bool sa_ns_readable = (rico_probe_read_text_bounded("/var/run/secrets/kubernetes.io/serviceaccount/namespace", ns_buf, sizeof(ns_buf), &ns_len) == 0 && ns_len > 0);
    char safe_ns[128] = {0};
    rico_probe_sanitize_json_ascii(ns_buf, safe_ns, sizeof(safe_ns));
    rico_probe_secure_zero(ns_buf, sizeof(ns_buf));

    static const char *const k_cloud_clis[] = { "kubectl", "aws", "az", "gcloud" };
    char cli_found[128] = {0};
    bool has_cloud_cli = (rico_probe_check_bin_in_path(k_cloud_clis, 4, cli_found, sizeof(cli_found)) == RICO_PROBE_OK);
    char safe_cli[128] = {0};
    rico_probe_sanitize_json_ascii(cli_found, safe_cli, sizeof(safe_cli));

    bool admin_conf_readable = (access("/etc/kubernetes/admin.conf", R_OK) == 0);

    const char *verdict = admin_conf_readable
        ? "KUBECONFIG_ADMIN_READABLE_EXPOSURE"
        : (sa_ns_readable ? "K8S_SERVICEACCOUNT_NAMESPACE_MOUNTED"
                          : (((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) ? "CLOUD_GROUP_CONFIG_WRITABLE" : "CLOUD_GROUPS_BOUNDARIES_HARDENED"));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1069.003\",\"k8s_sa_namespace_readable\":%s,\"k8s_namespace\":\"%s\","
             "\"kube_admin_conf_readable\":%s,\"cloud_cli_in_path\":%s,\"cloud_cli\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             sa_ns_readable ? "true" : "false", safe_ns,
             admin_conf_readable ? "true" : "false",
             has_cloud_cli ? "true" : "false", safe_cli,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1069.003 cloud/k8s group discovery audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1069_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "cloud_groups_discovery", "t1069-003-cloudgroups-audit", ctx->telemetry_json);
}

static int probe_t1069_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1069_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1069_003 = {
    .plugin_id           = "plugin-mitre-t1069-003-cloud-groups",
    .name                = "Cloud Groups and Kubernetes RBAC Namespace Discovery Probe",
    .technique_id        = "T1069.003",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe auditing Kubernetes service account namespace mounts and kubeconfig RBAC file permissions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1069_003_pre_check,
    .execute             = probe_t1069_003_execute,
    .gather_evidence     = probe_t1069_003_gather_evidence,
    .cleanup             = probe_t1069_003_cleanup,
    .verify_zero_residue = probe_t1069_003_verify_zero_residue,
};
