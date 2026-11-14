/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1098.005 - Device Registration Identity and WorkplaceJoin Boundary Probe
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

static int probe_t1098_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1098_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1098.005", RICO_REG_HKLM,
        "SOFTWARE\\Policies\\Microsoft\\Windows\\WorkplaceJoin",
        "/etc/machine-id", "/etc/sssd/sssd.conf");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/machine-id", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/sssd/sssd.conf", &p2_exists, &p2_blocked);

    bool machine_id_valid = false;
    char mid_buf[128];
    size_t mid_len = 0;
    if (rico_probe_read_text_bounded("/etc/machine-id", mid_buf, sizeof(mid_buf), &mid_len) == 0 && mid_len >= 32) {
        machine_id_valid = true;
    }
    rico_probe_secure_zero(mid_buf, sizeof(mid_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1098.005\",\"machine_id_status\":\"%s\",\"sssd_status\":\"%s\","
             "\"machine_id_present\":%s,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             machine_id_valid ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1098.005 Device registration identity boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1098_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "device_registration_audit", "t1098-005-device-reg", ctx->telemetry_json);
}

static int probe_t1098_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1098_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1098_005 = {
    .plugin_id           = "plugin-mitre-t1098-005-device-registration",
    .name                = "Device Registration Identity and WorkplaceJoin Boundary Probe",
    .technique_id        = "T1098.005",
    .tactic              = "persistence",
    .description         = "In-memory atomic probe auditing Windows WorkplaceJoin policy and Linux /etc/machine-id + /etc/sssd/sssd.conf device identity boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1098_005_pre_check,
    .execute             = probe_t1098_005_execute,
    .gather_evidence     = probe_t1098_005_gather_evidence,
    .cleanup             = probe_t1098_005_cleanup,
    .verify_zero_residue = probe_t1098_005_verify_zero_residue,
};
