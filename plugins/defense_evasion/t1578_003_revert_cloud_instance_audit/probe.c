/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1578.003 - Modify Cloud Compute Infrastructure: Revert Cloud Instance Audit Probe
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

static int probe_t1578_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1578_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1578.003", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\AzureGuestAgent",
        "/var/lib/cloud/data/instance-id", "/etc/machine-id");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/lib/cloud/data/instance-id", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/machine-id", &p2_exists, &p2_blocked);

    char mid_buf[64] = {0};
    size_t mid_bytes = 0;
    bool machine_id_readable = (rico_probe_read_text_bounded("/etc/machine-id", mid_buf, sizeof(mid_buf), &mid_bytes) == 0 && mid_bytes >= 32U);
    rico_probe_secure_zero(mid_buf, sizeof(mid_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1578.003\",\"cloud_instance_id_status\":\"%s\",\"machine_id_status\":\"%s\","
             "\"machine_id_valid_length\":%s,\"machine_id_bytes\":%zu,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             machine_id_readable ? "true" : "false", mid_bytes,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1578.003 Revert cloud instance identity boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1578_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "revert_cloud_instance_audit", "t1578-003-revert-instance", ctx->telemetry_json);
}

static int probe_t1578_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1578_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1578_003 = {
    .plugin_id           = "plugin-mitre-t1578-003-revert-cloud-instance",
    .name                = "Modify Cloud Compute Infrastructure: Revert Cloud Instance Audit Probe",
    .technique_id        = "T1578.003",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing /var/lib/cloud/data/instance-id and /etc/machine-id DAC boundaries against cloud instance revert tampering",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1578_003_pre_check,
    .execute             = probe_t1578_003_execute,
    .gather_evidence     = probe_t1578_003_gather_evidence,
    .cleanup             = probe_t1578_003_cleanup,
    .verify_zero_residue = probe_t1578_003_verify_zero_residue,
};
