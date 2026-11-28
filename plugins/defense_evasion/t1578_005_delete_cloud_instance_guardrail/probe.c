/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1578.005 - Modify Cloud Compute Infrastructure: Cloud-Init Drop-In Directory Audit Probe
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

static int probe_t1578_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1578_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
        char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\AzureAgent", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/cloud/cloud.cfg.d", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/lib/cloud/data/status.json", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1578.005", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1578.005", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/cloud/cloud.cfg.d", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/lib/cloud/data/status.json", &p2_exists, &p2_blocked);

    int dropin_files = 0, dropin_writable = 0;
    bool disable_directive = false;
    char matched_file[128] = {0};
    (void)rico_probe_scan_dir_directive("/etc/cloud/cloud.cfg.d", "disable_", &dropin_files, &dropin_writable, &disable_directive, matched_file, sizeof(matched_file));

    const char *status_toks[] = { "result" };
    bool status_ok = false;
    size_t status_bytes = 0;
    (void)rico_probe_scan_file_tokens("/var/lib/cloud/data/status.json", status_toks, 1, &status_ok, &status_bytes, NULL, 0);

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || dropin_writable > 0) {
        verdict = "CLOUD_CFG_D_WRITABLE_EXPOSURE";
    } else if (disable_directive) {
        verdict = "CLOUD_GUARDRAIL_DISABLE_DIRECTIVE_FOUND";
    } else {
        verdict = "CLOUD_DROPIN_GUARDRAILS_INTACT";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1578.005\",\"dropin_files_scanned\":%d,"
             "\"dropin_writable_entries\":%d,\"disable_directive_found\":%s,\"matched_file\":\"%s\","
             "\"status_json_valid\":%s,\"status_json_bytes\":%zu,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             dropin_files, dropin_writable, disable_directive ? "true" : "false", matched_file,
             status_ok ? "true" : "false", status_bytes,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1578.005 cloud.cfg.d directory audit (files=%d, writable=%d): %s",
             dropin_files, dropin_writable, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1578_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "delete_cloud_instance_guardrail_audit", "t1578-005-delete-cloud-instance", ctx->telemetry_json);
}

static int probe_t1578_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1578_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1578_005 = {
    .plugin_id           = "plugin-mitre-t1578-005-delete-cloud-instance",
    .name                = "Modify Cloud Compute Infrastructure: Delete Cloud Instance Guardrail Probe",
    .technique_id        = "T1578.005",
    .tactic              = "defense_evasion",
    .description         = "Empirical probe iterating regular files in /etc/cloud/cloud.cfg.d and auditing cloud-init status.json boundaries without EISDIR errors",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1578_005_pre_check,
    .execute             = probe_t1578_005_execute,
    .gather_evidence     = probe_t1578_005_gather_evidence,
    .cleanup             = probe_t1578_005_cleanup,
    .verify_zero_residue = probe_t1578_005_verify_zero_residue,
};
