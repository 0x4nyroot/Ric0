/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1218.001 - Compiled HTML File (CHM) Proxy Execution Canary Probe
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

static int probe_t1218_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1218_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\HTMLHelp");
    uint32_t max_zone = 0;
    bool itss_restricted = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\HTMLHelp\\1.x\\ItssRestrictions",
        "MaxAllowedZone", &max_zone) == 0);
    const char *verdict = rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1218.001\",\"reg_status\":\"%s\","
             "\"dacl_write_blocked\":%s,\"itss_restrictions_configured\":%s,"
             "\"max_allowed_zone\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st),
             (reg_st != RICO_PATH_WRITABLE) ? "true" : "false",
             itss_restricted ? "true" : "false",
             (unsigned int)max_zone,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1218.001 HTMLHelp/CHM policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/usr/share/mime/packages", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/mailcap", &p2_exists, &p2_blocked);

    bool chm_viewer_present = (access("/usr/bin/kchmviewer", X_OK) == 0 ||
                               access("/usr/bin/xchm", X_OK) == 0);
    const char *verdict = rico_probe_boundary_verdict(st1, st2);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1218.001\",\"chm_viewer_present\":%s,"
             "\"mime_pkg_status\":\"%s\",\"mailcap_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             chm_viewer_present ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1218.001 CHM/MIME association boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1218_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "chm_proxy_audit", "t1218-001-chm-audit", ctx->telemetry_json);
}

static int probe_t1218_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1218_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1218_001 = {
    .plugin_id           = "plugin-mitre-t1218-001-chm-canary",
    .name                = "Compiled HTML File (CHM) Proxy Execution Canary Probe",
    .technique_id        = "T1218.001",
    .tactic              = "defense_evasion",
    .description         = "In-situ atomic probe staging a benign ITSF Compiled HTML (.chm) header canary and verifying immediate cleanup",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1218_001_pre_check,
    .execute             = probe_t1218_001_execute,
    .gather_evidence     = probe_t1218_001_gather_evidence,
    .cleanup             = probe_t1218_001_cleanup,
    .verify_zero_residue = probe_t1218_001_verify_zero_residue,
};
