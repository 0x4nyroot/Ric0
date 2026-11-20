/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.010 - Obfuscated Files or Information: Command Obfuscation & Logging Audit Probe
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

static int probe_t1027_010_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_010_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t sbl = 0, mod_log = 0;
    (void)rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging",
        "EnableScriptBlockLogging", &sbl);
    (void)rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging",
        "EnableModuleLogging", &mod_log);
    const char *verdict = (sbl == 1U)
        ? "POWERSHELL_SCRIPT_BLOCK_LOGGING_ENFORCED"
        : "POWERSHELL_SCRIPT_BLOCK_LOGGING_DISABLED";
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1027.010\","
             "\"script_block_logging\":%u,\"module_logging\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)sbl, (unsigned int)mod_log, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1027.010 Windows PowerShell ScriptBlockLogging audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/bash.bashrc", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/profile", &p2_exists, &p2_blocked);

    int audit_rules = 0, audit_writable = 0;
    bool execve_audited = false;
    (void)rico_probe_scan_dir_directive("/etc/audit/rules.d", "execve",
                                        &audit_rules, &audit_writable, &execve_audited, NULL, 0);

    size_t cmdline_bytes = 0;
    char cmdline_buf[256] = {0};
    FILE *fp = fopen("/proc/self/cmdline", "rb");
    if (fp) {
        cmdline_bytes = fread(cmdline_buf, 1, sizeof(cmdline_buf) - 1, fp);
        fclose(fp);
    }
    bool obfus_in_cmdline = false;
    for (size_t i = 0; i < cmdline_bytes; i++) {
        if (cmdline_buf[i] == '^' || cmdline_buf[i] == '`') obfus_in_cmdline = true;
    }
    rico_probe_secure_zero(cmdline_buf, sizeof(cmdline_buf));

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || audit_writable > 0) {
        verdict = "SHELL_PROFILE_OR_AUDIT_RULE_WRITABLE";
    } else if (obfus_in_cmdline) {
        verdict = "CMDLINE_OBFUSCATION_META_CHARS_PRESENT";
    } else if (execve_audited) {
        verdict = "AUDITD_EXECVE_LOGGING_ENABLED";
    } else {
        verdict = "SHELL_BOUNDARIES_HARDENED_NO_EXECVE_AUDIT_RULES";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.010\",\"cmdline_bytes\":%zu,\"cmdline_obfuscation_chars\":%s,"
             "\"auditd_rules_files\":%d,\"auditd_execve_rule\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             cmdline_bytes, obfus_in_cmdline ? "true" : "false",
             audit_rules, execve_audited ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1027.010 Shell boundary & auditd execve telemetry (audit_rules=%d): %s",
             audit_rules, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1027_010_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "command_obfuscation_token_canary", "t1027-010-cmd-obfuscation", ctx->telemetry_json);
}

static int probe_t1027_010_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_010_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_010 = {
    .plugin_id           = "plugin-mitre-t1027-010-command-obfuscation",
    .name                = "Obfuscated Files or Information: Command Obfuscation Token Insertion Probe",
    .technique_id        = "T1027.010",
    .tactic              = "defense_evasion",
    .description         = "Atomic probe auditing /proc/self/cmdline, auditd execve logging rules, /etc/bash.bashrc and /etc/profile ACLs, and Windows ScriptBlockLogging policies",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_010_pre_check,
    .execute             = probe_t1027_010_execute,
    .gather_evidence     = probe_t1027_010_gather_evidence,
    .cleanup             = probe_t1027_010_cleanup,
    .verify_zero_residue = probe_t1027_010_verify_zero_residue,
};
