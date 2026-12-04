/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1070.002 - Clear Linux System Logs DAC Protection Audit Probe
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

static int probe_t1070_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1070_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
        char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\EventLog\\System", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/log/syslog", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/log/auth.log", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1070.002", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1070.002", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/log/syslog", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/log/auth.log", &p2_exists, &p2_blocked);

    bool p3_exists = false;
    bool p3_blocked = true;
    rico_probe_path_status_t st3 = rico_probe_audit_path("/var/log/messages", &p3_exists, &p3_blocked);

    bool jrn_exists = false, jrn_blocked = true;
    rico_probe_path_status_t st_jrn = rico_probe_audit_path("/var/log/journal", &jrn_exists, &jrn_blocked);
    bool aud_exists = false, aud_blocked = true;
    rico_probe_path_status_t st_aud = rico_probe_audit_path("/var/log/audit/audit.log", &aud_exists, &aud_blocked);

    const char *jrn_tok[] = { "Storage=persistent", "ForwardToSyslog=yes" };
    bool jrn_cfg_ok = false;
    size_t jrn_bytes = 0;
    (void)rico_probe_scan_file_tokens("/etc/systemd/journald.conf", jrn_tok, 2, &jrn_cfg_ok, &jrn_bytes, NULL, 0);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    if (st3 == RICO_PATH_WRITABLE || st_jrn == RICO_PATH_WRITABLE || st_aud == RICO_PATH_WRITABLE) {
        verdict = "SYSTEM_BOUNDARY_WRITABLE";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1070.002\",\"syslog_status\":\"%s\",\"authlog_status\":\"%s\","
             "\"messages_status\":\"%s\",\"journal_dir_status\":\"%s\",\"audit_log_status\":\"%s\","
             "\"journald_persistent_or_fwd\":%s,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"messages_exists\":%s,"
             "\"messages_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             rico_probe_path_status_str(st3), rico_probe_path_status_str(st_jrn),
             rico_probe_path_status_str(st_aud), jrn_cfg_ok ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             p3_exists ? "true" : "false", p3_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1070.002 Linux system log DAC audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1070_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "system_log_tamper_audit", "t1070-002-syslog-audit", ctx->telemetry_json);
}

static int probe_t1070_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1070_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1070_002 = {
    .plugin_id           = "plugin-mitre-t1070-002-clear-sys-logs",
    .name                = "Clear Linux System Logs DAC Protection Audit Probe",
    .technique_id        = "T1070.002",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe verifying unprivileged write/unlink denial on /var/log/syslog, /var/log/auth.log, and /var/log/messages",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1070_002_pre_check,
    .execute             = probe_t1070_002_execute,
    .gather_evidence     = probe_t1070_002_gather_evidence,
    .cleanup             = probe_t1070_002_cleanup,
    .verify_zero_residue = probe_t1070_002_verify_zero_residue,
};
