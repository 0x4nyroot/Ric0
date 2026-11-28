/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1609 - Container Administration Command Kubelet Config DAC Probe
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

static int probe_t1609_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1609_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
        char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\kubelet", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/lib/kubelet/config.yaml", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/kubernetes/kubelet.conf", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1609", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1609", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/lib/kubelet/config.yaml", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/kubernetes/kubelet.conf", &p2_exists, &p2_blocked);

    const char *klet_tok[] = { "anonymous", "authorization", "readOnlyPort" };
    bool klet_cfg_parsed = false;
    size_t klet_bytes = 0;
    (void)rico_probe_scan_file_tokens("/var/lib/kubelet/config.yaml", klet_tok, 3, &klet_cfg_parsed, &klet_bytes, NULL, 0);

    char k8s_bin[256] = {0};
    const char *k8s_cands[] = { "kubectl", "crictl", "kubelet" };
    bool k8s_cli = (rico_probe_check_bin_in_path(k8s_cands, 3, k8s_bin, sizeof(k8s_bin)) == 0);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1152];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1609\",\"kubelet_config_status\":\"%s\",\"kubelet_conf_status\":\"%s\","
             "\"kubelet_policy_tokens_parsed\":%s,\"k8s_admin_cli_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             klet_cfg_parsed ? "true" : "false", k8s_cli ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1609 Container administration command boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1609_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "container_admin_command_audit", "t1609-container-admin", ctx->telemetry_json);
}

static int probe_t1609_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1609_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1609 = {
    .plugin_id           = "plugin-mitre-t1609-container-admin-command",
    .name                = "Container Administration Command Kubelet Config DAC Probe",
    .technique_id        = "T1609",
    .tactic              = "execution",
    .description         = "In-memory atomic probe auditing /var/lib/kubelet/config.yaml and /etc/kubernetes/kubelet.conf DAC boundaries against unauthorized container administration",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1609_pre_check,
    .execute             = probe_t1609_execute,
    .gather_evidence     = probe_t1609_gather_evidence,
    .cleanup             = probe_t1609_cleanup,
    .verify_zero_residue = probe_t1609_verify_zero_residue,
};
