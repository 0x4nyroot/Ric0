/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1552.007 - Unsecured Credentials: Container API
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
#include <stdbool.h>

#if !defined(_WIN32)
#include <unistd.h>
#endif

#include "rico_probe.h"

static int probe_t1552_007_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1552_007_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *userprofile = getenv("USERPROFILE");
    char kube_cfg[512] = {0}, docker_cfg[512] = {0};
    bool kube_exists = false, docker_auth_found = false;
    if (userprofile && userprofile[0]) {
        snprintf(kube_cfg, sizeof(kube_cfg), "%.440s\\.kube\\config", userprofile);
        snprintf(docker_cfg, sizeof(docker_cfg), "%.440s\\.docker\\config.json", userprofile);
        bool tmp_blk = true;
        (void)rico_probe_audit_path(kube_cfg, &kube_exists, &tmp_blk);
        const char *dtok[] = { "\"auth\"", "\"credsStore\"" };
        size_t dbytes = 0;
        (void)rico_probe_scan_file_tokens(docker_cfg, dtok, 2, &docker_auth_found, &dbytes, NULL, 0);
    }

    rico_probe_path_status_t docker_svc = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\Docker");

    const char *verdict = (kube_exists || docker_auth_found)
        ? "CONTAINER_USER_KUBE_OR_DOCKER_CREDENTIALS_PRESENT"
        : "CONTAINER_CREDENTIALS_ABSENT";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1552.007\","
             "\"user_kubeconfig_exists\":%s,\"docker_auth_or_creds_present\":%s,"
             "\"docker_service_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             kube_exists ? "true" : "false", docker_auth_found ? "true" : "false",
             rico_probe_path_status_str(docker_svc), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1552.007 Container API credentials audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL)) {
            char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\Docker", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/run/secrets/kubernetes.io/serviceaccount/token", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/run/docker.sock", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1552.007", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1552.007", verdict);
    return RICO_PROBE_OK;
    }

    char custom_token[256] = {0};
    (void)rico_probe_param_get_str(ctx->params_json, "target_path", custom_token, sizeof(custom_token), "");
    const char *sa_token_path = (custom_token[0] != '\0')
        ? custom_token
        : "/var/run/secrets/kubernetes.io/serviceaccount/token";

    bool sa_exists = false, sa_blocked = true;
    rico_probe_path_status_t st_sa = rico_probe_audit_path(sa_token_path, &sa_exists, &sa_blocked);
    bool sa_readable = (access(sa_token_path, R_OK) == 0);

    bool sock_exists = false, sock_blocked = true;
    rico_probe_path_status_t st_sock = rico_probe_audit_path("/var/run/docker.sock", &sock_exists, &sock_blocked);
    bool docker_sock_rw = (access("/var/run/docker.sock", R_OK | W_OK) == 0);

    const char *home = getenv("HOME");
    bool kubeconfig_readable = false, docker_cfg_has_auth = false;
    if (home && home[0]) {
        char kube_path[512], dock_path[512];
        snprintf(kube_path, sizeof(kube_path), "%.460s/.kube/config", home);
        snprintf(dock_path, sizeof(dock_path), "%.460s/.docker/config.json", home);
        kubeconfig_readable = (access(kube_path, R_OK) == 0);
        const char *dtok[] = { "\"auth\"", "\"credsStore\"" };
        size_t dbytes = 0;
        (void)rico_probe_scan_file_tokens(dock_path, dtok, 2, &docker_cfg_has_auth, &dbytes, NULL, 0);
    }

    const char *cg_tokens[] = { "kubepods", "docker", "containerd", "libpod" };
    bool in_container = false;
    size_t cg_bytes = 0;
    (void)rico_probe_scan_file_tokens("/proc/1/cgroup", cg_tokens, 4, &in_container, &cg_bytes, NULL, 0);

    const char *verdict;
    if ((sa_exists && sa_readable) || (sock_exists && docker_sock_rw)) {
        verdict = "CONTAINER_API_TOKEN_OR_SOCKET_ACCESSIBLE";
    } else if (kubeconfig_readable || docker_cfg_has_auth) {
        verdict = "USER_KUBE_OR_DOCKER_CREDENTIALS_PRESENT";
    } else {
        verdict = "CONTAINER_API_CREDENTIALS_ABSENT_OR_LOCKED";
    }

    char safe_tok[256];
    rico_probe_sanitize_json_ascii(sa_token_path, safe_tok, sizeof(safe_tok));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1552.007\",\"sa_token_path\":\"%s\","
             "\"sa_token_status\":\"%s\",\"sa_token_exists\":%s,\"sa_token_readable\":%s,"
             "\"docker_sock_status\":\"%s\",\"docker_sock_exists\":%s,\"docker_sock_rw\":%s,"
             "\"user_kubeconfig_readable\":%s,\"docker_cfg_auth_present\":%s,"
             "\"container_cgroup_detected\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_tok, rico_probe_path_status_str(st_sa),
             sa_exists ? "true" : "false", sa_readable ? "true" : "false",
             rico_probe_path_status_str(st_sock),
             sock_exists ? "true" : "false", docker_sock_rw ? "true" : "false",
             kubeconfig_readable ? "true" : "false", docker_cfg_has_auth ? "true" : "false",
             in_container ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1552.007 Container API & Docker socket audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1552_007_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "container_api_credentials_audit", "t1552-007-container-creds", ctx->telemetry_json);
}

static int probe_t1552_007_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1552_007_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1552_007 = {
    .plugin_id           = "plugin-mitre-t1552-007-container-api-creds",
    .name                = "Unsecured Credentials: Container API",
    .technique_id        = "T1552.007",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Kubernetes serviceaccount bearer token mounts, Docker socket RW access, ~/.kube/config, ~/.docker/config.json, and container cgroup context",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1552_007_pre_check,
    .execute             = probe_t1552_007_execute,
    .gather_evidence     = probe_t1552_007_gather_evidence,
    .cleanup             = probe_t1552_007_cleanup,
    .verify_zero_residue = probe_t1552_007_verify_zero_residue,
};
