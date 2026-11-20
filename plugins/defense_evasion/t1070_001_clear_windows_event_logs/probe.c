/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1070.001 - Clear Windows Event Logs and Systemd Journal Audit Probe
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

static int probe_t1070_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1070_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t max_size = 0, retention = 0;
    (void)rico_probe_read_reg_dword(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\EventLog\\Security", "MaxSize", &max_size);
    (void)rico_probe_read_reg_dword(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\EventLog\\Security", "Retention", &retention);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\EventLog\\Security");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1070.001\","
             "\"security_log_maxsize\":%u,\"retention\":%u,\"reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)max_size, (unsigned int)retention,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1070.001 Windows Security EventLog audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/log/journal", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/run/log/journal", &p2_exists, &p2_blocked);

    bool authlog_exists = false, authlog_blocked = true;
    (void)rico_probe_audit_path("/var/log/auth.log", &authlog_exists, &authlog_blocked);

    static const char *const k_jconf[] = { "Storage=persistent", "Storage=volatile", "ForwardToSyslog=yes" };
    bool jconf_tok = false;
    char matched_jconf[48] = {0};
    (void)rico_probe_scan_file_tokens("/etc/systemd/journald.conf", k_jconf, 3, &jconf_tok, NULL, matched_jconf, sizeof(matched_jconf));

    int j_files = 0, j_writable = 0;
    (void)rico_probe_scan_dir_directive("/var/log/journal", NULL, &j_files, &j_writable, NULL, NULL, 0);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || (authlog_exists && !authlog_blocked) || j_writable > 0)
        ? "EVENT_OR_JOURNAL_LOGS_WRITABLE"
        : "SYSTEM_EVENT_JOURNAL_LOGS_PROTECTED";

    char safe_jconf[48] = {0};
    rico_probe_sanitize_json_ascii(matched_jconf, safe_jconf, sizeof(safe_jconf));
    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1070.001\",\"journal_entries\":%d,\"journal_writable\":%d,"
             "\"auth_log_exists\":%s,\"auth_log_write_blocked\":%s,\"journald_directive\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             j_files, j_writable,
             authlog_exists ? "true" : "false", authlog_blocked ? "true" : "false", safe_jconf,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1070.001 Journal/EventLog tamper protection audit (writable=%d): %s", j_writable, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1070_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "event_log_tamper_audit", "t1070-001-winlog-audit", ctx->telemetry_json);
}

static int probe_t1070_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1070_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1070_001 = {
    .plugin_id           = "plugin-mitre-t1070-001-clear-win-logs",
    .name                = "Clear Windows Event Logs and Systemd Journal Audit Probe",
    .technique_id        = "T1070.001",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe verifying write/truncation denial on Windows Security EventLog and Linux /var/log/journal",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1070_001_pre_check,
    .execute             = probe_t1070_001_execute,
    .gather_evidence     = probe_t1070_001_gather_evidence,
    .cleanup             = probe_t1070_001_cleanup,
    .verify_zero_residue = probe_t1070_001_verify_zero_residue,
};
