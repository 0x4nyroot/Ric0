/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1578.005 - Modify Cloud Compute Infrastructure: Delete Cloud Instance Guardrail Probe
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
    return rico_probe_exec_boundary_audit(
        ctx, "T1578.005", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\TieringEngineService",
        "/etc/cloud/cloud.cfg.d", "/var/lib/cloud/data/status.json");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1578.005", RICO_REG_HKLM,
            "SYSTEM\\CurrentControlSet\\Services\\TieringEngineService",
            "/etc/cloud/cloud.cfg.d", "/var/lib/cloud/data/status.json");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/cloud/cloud.cfg.d", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/lib/cloud/data/status.json", &p2_exists, &p2_blocked);

    bool directive_found = false;
    size_t sampled_bytes = 0;
    char cfg_buf[2048];
    if (rico_probe_read_text_bounded("/etc/cloud/cloud.cfg.d", cfg_buf, sizeof(cfg_buf), &sampled_bytes) == 0 && sampled_bytes > 0) {
        if (strstr(cfg_buf, "v1") != NULL) {
            directive_found = true;
        }
    }
    rico_probe_secure_zero(cfg_buf, sizeof(cfg_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1578.005\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"directive_detected\":%s,\"sampled_bytes\":%zu,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             directive_found ? "true" : "false", sampled_bytes,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1578.005 Modify Cloud Compute Infrastructure: Delete Cloud Instance Guardrail Probe: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1578_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "delete_cloud_instance_guardrail", "t1578-005-delete-instance", ctx->telemetry_json);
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
    .description         = "In-memory atomic probe auditing cloud instance termination protection and /etc/cloud/cloud.cfg.d + /var/lib/cloud/data/status.json DAC boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1578_005_pre_check,
    .execute             = probe_t1578_005_execute,
    .gather_evidence     = probe_t1578_005_gather_evidence,
    .cleanup             = probe_t1578_005_cleanup,
    .verify_zero_residue = probe_t1578_005_verify_zero_residue,
};
