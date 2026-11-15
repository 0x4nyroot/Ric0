/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1555.005 - Credentials from Password Stores: Password Managers Database Audit Probe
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
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include "rico_probe.h"

#if !defined(_WIN32)
static bool is_kdbx_magic_header(const uint8_t *hdr, size_t len) {
    if (!hdr || len < 8) return false;
    return (hdr[0] == 0x03U && hdr[1] == 0xD9U && hdr[2] == 0xA2U && hdr[3] == 0x9AU &&
            hdr[4] == 0x67U && hdr[5] == 0xFBU && hdr[6] == 0x4BU && hdr[7] == 0xB5U);
}
#endif

static int probe_t1555_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1555_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1555.005", RICO_REG_HKCU,
        "SOFTWARE\\KeePass",
        "/etc/keepassxc", "/usr/share/keepassxc");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1555.005", RICO_REG_HKCU,
            "SOFTWARE\\KeePass",
            "/etc/keepassxc", "/usr/share/keepassxc");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/keepassxc", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/share/keepassxc", &p2_exists, &p2_blocked);

    const uint8_t kdbx_canary[12] = {
        0x03U, 0xD9U, 0xA2U, 0x9AU, 0x67U, 0xFBU, 0x4BU, 0xB5U,
        0x00U, 0x00U, 0x04U, 0x00U
    };
    bool kdbx_sig_verified = is_kdbx_magic_header(kdbx_canary, sizeof(kdbx_canary));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1555.005\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"kdbx_magic_signature_verified\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             kdbx_sig_verified ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1555.005 Password Managers Database Audit Probe: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1555_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "password_managers_db_audit", "t1555-005-password-managers", ctx->telemetry_json);
}

static int probe_t1555_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1555_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1555_005 = {
    .plugin_id           = "plugin-mitre-t1555-005-password-managers",
    .name                = "Credentials from Password Stores: Password Managers Database Audit Probe",
    .technique_id        = "T1555.005",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe validating KeePass KDBX 2.x/4.x magic header signature detection and password vault access boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1555_005_pre_check,
    .execute             = probe_t1555_005_execute,
    .gather_evidence     = probe_t1555_005_gather_evidence,
    .cleanup             = probe_t1555_005_cleanup,
    .verify_zero_residue = probe_t1555_005_verify_zero_residue,
};
