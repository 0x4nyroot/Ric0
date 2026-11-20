/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1218.003 - CMSTP and Electron Application Proxy Execution Canary Probe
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

static int probe_t1218_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1218_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    const char *run_as_node = getenv("ELECTRON_RUN_AS_NODE");
    bool electron_run_as_node_set = (run_as_node != NULL && run_as_node[0] != '\0');

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Connection Manager");
    const char *verdict = electron_run_as_node_set
                              ? "ELECTRON_RUN_AS_NODE_ENV_SET"
                              : rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1218.003\",\"reg_status\":\"%s\","
             "\"dacl_write_blocked\":%s,\"electron_run_as_node_set\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st),
             (reg_st != RICO_PATH_WRITABLE) ? "true" : "false",
             electron_run_as_node_set ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1218.003 CMSTP/Electron proxy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/kernel/unprivileged_userns_clone", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/local/bin", &p2_exists, &p2_blocked);

    int unpriv_userns_clone = -1;
    char userns_buf[32];
    size_t userns_len = 0;
    if (rico_probe_read_text_bounded("/proc/sys/kernel/unprivileged_userns_clone", userns_buf, sizeof(userns_buf), &userns_len) == 0 &&
        userns_len > 0) {
        unpriv_userns_clone = (userns_buf[0] == '1') ? 1 : 0;
    }
    rico_probe_secure_zero(userns_buf, sizeof(userns_buf));

    const char *verdict = electron_run_as_node_set
                              ? "ELECTRON_RUN_AS_NODE_ENV_SET"
                              : rico_probe_boundary_verdict(st1, st2);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1218.003\",\"electron_run_as_node_set\":%s,"
             "\"unprivileged_userns_clone\":%d,\"userns_sysctl_status\":\"%s\",\"local_bin_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             electron_run_as_node_set ? "true" : "false",
             unpriv_userns_clone,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1218.003 Electron/userns proxy execution audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1218_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "electron_cmstp_audit", "t1218-003-electron-audit", ctx->telemetry_json);
}

static int probe_t1218_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1218_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1218_003 = {
    .plugin_id           = "plugin-mitre-t1218-003-electron-canary",
    .name                = "CMSTP and Electron Application Proxy Execution Canary Probe",
    .technique_id        = "T1218.003",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing ELECTRON_RUN_AS_NODE, kernel unprivileged_userns_clone, and Windows Connection Manager registry ACLs",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1218_003_pre_check,
    .execute             = probe_t1218_003_execute,
    .gather_evidence     = probe_t1218_003_gather_evidence,
    .cleanup             = probe_t1218_003_cleanup,
    .verify_zero_residue = probe_t1218_003_verify_zero_residue,
};
