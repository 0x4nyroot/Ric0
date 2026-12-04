/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1578.004 - Modify Cloud Compute Infrastructure: Modify Cloud Instance & User-Data Audit Probe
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

#include "rico_probe.h"

static int probe_t1578_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1578_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
        char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\Ec2Config", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/cloud/cloud.cfg", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/lib/cloud/instance/user-data.txt", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1578.004", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1578.004", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/cloud/cloud.cfg", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/lib/cloud/instance/user-data.txt", &p2_exists, &p2_blocked);

    const char *cfg_toks[] = { "cloud_init_modules", "ssh_pwauth: true", "disable_root: false" };
    bool cfg_modules_present = false;
    bool insecure_ssh_or_root = false;
    size_t cfg_bytes = 0;
    (void)rico_probe_scan_file_tokens("/etc/cloud/cloud.cfg", cfg_toks, 1, &cfg_modules_present, &cfg_bytes, NULL, 0);
    (void)rico_probe_scan_file_tokens("/etc/cloud/cloud.cfg", cfg_toks + 1, 2, &insecure_ssh_or_root, NULL, NULL, 0);

    const char *ud_toks[] = { "BEGIN ", "AWS_SECRET", "password", "curl " };
    bool userdata_sensitive = false;
    size_t userdata_bytes = 0;
    (void)rico_probe_scan_file_tokens("/var/lib/cloud/instance/user-data.txt", ud_toks, 4, &userdata_sensitive, &userdata_bytes, NULL, 0);

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "CLOUD_INIT_CONFIG_WRITABLE_EXPOSURE";
    } else if (userdata_sensitive || insecure_ssh_or_root) {
        verdict = "CLOUD_INSTANCE_CONFIG_WEAKNESS_DETECTED";
    } else {
        verdict = "CLOUD_INSTANCE_BOUNDARIES_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1578.004\",\"cloud_cfg_modules_present\":%s,\"cloud_cfg_bytes\":%zu,"
             "\"insecure_ssh_or_root\":%s,\"userdata_sensitive_marker\":%s,\"userdata_bytes\":%zu,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             cfg_modules_present ? "true" : "false", cfg_bytes,
             insecure_ssh_or_root ? "true" : "false",
             userdata_sensitive ? "true" : "false", userdata_bytes,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1578.004 Cloud instance config audit (cfg_bytes=%zu, userdata_sensitive=%s): %s",
             cfg_bytes, userdata_sensitive ? "true" : "false", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1578_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "modify_cloud_instance_audit", "t1578-004-modify-cloud-instance", ctx->telemetry_json);
}

static int probe_t1578_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1578_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1578_004 = {
    .plugin_id           = "plugin-mitre-t1578-004-modify-cloud-instance",
    .name                = "Modify Cloud Compute Infrastructure: Modify Cloud Instance Audit Probe",
    .technique_id        = "T1578.004",
    .tactic              = "defense_evasion",
    .description         = "Empirical probe scanning /etc/cloud/cloud.cfg and /var/lib/cloud/instance/user-data.txt for write exposure, weak root/SSH rules, and inline user-data credentials",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1578_004_pre_check,
    .execute             = probe_t1578_004_execute,
    .gather_evidence     = probe_t1578_004_gather_evidence,
    .cleanup             = probe_t1578_004_cleanup,
    .verify_zero_residue = probe_t1578_004_verify_zero_residue,
};
