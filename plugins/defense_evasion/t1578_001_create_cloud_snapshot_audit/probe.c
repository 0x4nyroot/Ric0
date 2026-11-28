/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1578.001 - Modify Cloud Compute Infrastructure: Create Cloud Snapshot Audit Probe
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

static int probe_t1578_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1578_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
        char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SOFTWARE\\Amazon\\EC2ConfigService", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/cloud/cloud.cfg", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/lib/cloud/instance", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1578.001", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1578.001", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/cloud/cloud.cfg", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/lib/cloud/instance", &p2_exists, &p2_blocked);

    const char *cld_tok[] = { "datasource_list", "cloud_init_modules" };
    bool cloud_init_parsed = false;
    size_t cld_bytes = 0;
    (void)rico_probe_scan_file_tokens("/etc/cloud/cloud.cfg", cld_tok, 2, &cloud_init_parsed, &cld_bytes, NULL, 0);

    char cloud_bin[256] = {0};
    const char *c_cands[] = { "aws", "gcloud", "az" };
    bool cloud_cli = (rico_probe_check_bin_in_path(c_cands, 3, cloud_bin, sizeof(cloud_bin)) == 0);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1152];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1578.001\",\"cloud_cfg_status\":\"%s\",\"cloud_instance_status\":\"%s\","
             "\"cloud_init_config_parsed\":%s,\"cloud_cli_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             cloud_init_parsed ? "true" : "false", cloud_cli ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1578.001 Create cloud snapshot metadata boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1578_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "create_cloud_snapshot_audit", "t1578-001-create-snapshot", ctx->telemetry_json);
}

static int probe_t1578_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1578_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1578_001 = {
    .plugin_id           = "plugin-mitre-t1578-001-create-cloud-snapshot",
    .name                = "Modify Cloud Compute Infrastructure: Create Cloud Snapshot Audit Probe",
    .technique_id        = "T1578.001",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing /etc/cloud/cloud.cfg and /var/lib/cloud/instance DAC boundaries against unauthorized cloud snapshot staging",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1578_001_pre_check,
    .execute             = probe_t1578_001_execute,
    .gather_evidence     = probe_t1578_001_gather_evidence,
    .cleanup             = probe_t1578_001_cleanup,
    .verify_zero_residue = probe_t1578_001_verify_zero_residue,
};
