/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1037.004 - Boot or Logon Initialization Scripts: RC Scripts Linux Probe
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

#if defined(__linux__)
static bool t1037_004_rc_local_has_exec_lines(const char *path, int *noncomment_lines_out) {
    if (noncomment_lines_out) *noncomment_lines_out = 0;
    if (!path) return false;
    FILE *fp = fopen(path, "r");
    if (!fp) return false;

    char line[512];
    int count = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        const char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '\n' || *p == '\r' || *p == '#') continue;
        if (strncmp(p, "exit 0", 6) == 0 && (p[6] == '\0' || p[6] == '\n' || p[6] == '\r' || p[6] == ' ')) continue;
        count++;
    }
    fclose(fp);
    if (noncomment_lines_out) *noncomment_lines_out = count;
    return (count > 0);
}
#endif

static int probe_t1037_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1037_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(__linux__)
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/rc.local", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/rc.d/rc.local", &p2_exists, &p2_blocked);

    int rc_local_cmds = 0, rc_d_cmds = 0;
    bool rc_local_active = t1037_004_rc_local_has_exec_lines("/etc/rc.local", &rc_local_cmds);
    bool rc_d_active = t1037_004_rc_local_has_exec_lines("/etc/rc.d/rc.local", &rc_d_cmds);

    bool unit_exists = false, unit_blocked = true;
    (void)rico_probe_audit_path("/lib/systemd/system/rc-local.service", &unit_exists, &unit_blocked);

    int rc2_files = 0, rc2_writable = 0;
    (void)rico_probe_scan_dir_directive("/etc/rc2.d", NULL, &rc2_files, &rc2_writable, NULL, NULL, 0);

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || rc2_writable > 0) {
        verdict = "RC_SCRIPT_WRITABLE_WEAKNESS";
    } else if (rc_local_active || rc_d_active) {
        verdict = "RC_LOCAL_CUSTOM_COMMANDS_PRESENT";
    } else {
        verdict = "RC_SCRIPTS_BOUNDARIES_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1037.004\","
             "\"rc_local_active\":%s,\"rc_local_cmd_lines\":%d,"
             "\"rc_d_local_active\":%s,\"rc_d_cmd_lines\":%d,"
             "\"rc_local_systemd_unit_exists\":%s,\"rc2_d_files\":%d,\"rc2_d_writable\":%d,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rc_local_active ? "true" : "false", rc_local_cmds,
             rc_d_active ? "true" : "false", rc_d_cmds,
             unit_exists ? "true" : "false", rc2_files, rc2_writable,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1037.004 Linux RC scripts audit (rc.local cmds=%d, rc2.d files=%d): %s",
             rc_local_cmds + rc_d_cmds, rc2_files, verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1037.004 Linux RC scripts probe requires a Linux host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1037_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "rc_scripts_linux_audit", "t1037-004-rc-scripts", ctx->telemetry_json);
}

static int probe_t1037_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1037_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1037_004 = {
    .plugin_id           = "plugin-mitre-t1037-004-rc-scripts-linux",
    .name                = "Boot or Logon Initialization Scripts: RC Scripts Linux Probe",
    .technique_id        = "T1037.004",
    .tactic              = "persistence",
    .description         = "Linux-only atomic probe auditing /etc/rc.local, /etc/rc.d/rc.local, /etc/rc2.d write boundaries and non-comment startup commands",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1037_004_pre_check,
    .execute             = probe_t1037_004_execute,
    .gather_evidence     = probe_t1037_004_gather_evidence,
    .cleanup             = probe_t1037_004_cleanup,
    .verify_zero_residue = probe_t1037_004_verify_zero_residue,
};
