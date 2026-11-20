/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1548 - Abuse Elevation Control Mechanism: Sudoers, Setuid & PAM Wheel Posture Probe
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
#if !defined(_WIN32)
#include <unistd.h>
#include <sys/stat.h>
#endif

#include "rico_probe.h"

static int probe_t1548_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1548_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t enable_lua = 0, consent_prompt = 0;
    bool lua_ok = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
        "EnableLUA", &enable_lua) == RICO_PROBE_OK);
    bool prompt_ok = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
        "ConsentPromptBehaviorAdmin", &consent_prompt) == RICO_PROBE_OK);
    const char *verdict = (lua_ok && enable_lua == 0)
        ? "UAC_DISABLED_ELEVATION_RISK"
        : ((prompt_ok && consent_prompt == 0) ? "UAC_SILENT_ELEVATION_ENABLED" : "UAC_POLICY_ENFORCED");
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1548\","
             "\"enable_lua\":%u,\"consent_prompt_behavior_admin\":%u,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)enable_lua, (unsigned int)consent_prompt, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1548 Windows UAC elevation policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/pam.d/su", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/sudo.conf", &p2_exists, &p2_blocked);

    const char *wheel_toks[] = { "pam_wheel.so" };
    bool pam_wheel_enforced = false;
    size_t pam_bytes = 0;
    (void)rico_probe_scan_file_tokens("/etc/pam.d/su", wheel_toks, 1, &pam_wheel_enforced, &pam_bytes, NULL, 0);

    int sudoers_d_files = 0, sudoers_d_writable = 0;
    bool nopasswd_in_d = false;
    (void)rico_probe_scan_dir_directive("/etc/sudoers.d", "NOPASSWD", &sudoers_d_files, &sudoers_d_writable, &nopasswd_in_d, NULL, 0);

    const char *nopasswd_toks[] = { "NOPASSWD" };
    bool nopasswd_main = false;
    (void)rico_probe_scan_file_tokens("/etc/sudoers", nopasswd_toks, 1, &nopasswd_main, NULL, NULL, 0);

    int no_new_privs = -1;
    FILE *sfp = fopen("/proc/self/status", "r");
    if (sfp) {
        char line[128];
        while (fgets(line, sizeof(line), sfp) != NULL) {
            if (strncmp(line, "NoNewPrivs:", 11) == 0) {
                no_new_privs = (int)strtol(line + 11, NULL, 10);
                break;
            }
        }
        fclose(sfp);
        rico_probe_secure_zero(line, sizeof(line));
    }

    struct stat st_pkexec;
    bool pkexec_suid = (stat("/usr/bin/pkexec", &st_pkexec) == 0 && (st_pkexec.st_mode & S_ISUID) != 0);

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || sudoers_d_writable > 0) {
        verdict = "ELEVATION_CONFIG_WRITABLE_EXPOSURE";
    } else if (nopasswd_in_d || nopasswd_main) {
        verdict = "SUDO_NOPASSWD_RULE_DETECTED";
    } else if (!pam_wheel_enforced) {
        verdict = "PAM_WHEEL_RESTRICTION_ABSENT";
    } else {
        verdict = "ELEVATION_CONTROL_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1548\",\"pam_wheel_enforced\":%s,\"pam_bytes\":%zu,"
             "\"sudoers_d_files\":%d,\"sudoers_d_writable\":%d,\"nopasswd_detected\":%s,"
             "\"no_new_privs\":%d,\"pkexec_suid\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             pam_wheel_enforced ? "true" : "false", pam_bytes,
             sudoers_d_files, sudoers_d_writable, (nopasswd_in_d || nopasswd_main) ? "true" : "false",
             no_new_privs, pkexec_suid ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1548 Elevation control audit (pam_wheel=%s, nopasswd=%s, nnp=%d): %s",
             pam_wheel_enforced ? "true" : "false", (nopasswd_in_d || nopasswd_main) ? "true" : "false",
             no_new_privs, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1548_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "elevation_control_mechanism_audit", "t1548-elevation-control", ctx->telemetry_json);
}

static int probe_t1548_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1548_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1548 = {
    .plugin_id           = "plugin-mitre-t1548-abuse-elevation-control",
    .name                = "Abuse Elevation Control Mechanism PAM Wheel and Polkit Boundary Probe",
    .technique_id        = "T1548",
    .tactic              = "privilege_escalation",
    .description         = "Empirical probe checking PAM pam_wheel enforcement, /etc/sudoers.d NOPASSWD rules, NoNewPrivs flag, pkexec SUID bit, and Windows UAC policy",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1548_pre_check,
    .execute             = probe_t1548_execute,
    .gather_evidence     = probe_t1548_gather_evidence,
    .cleanup             = probe_t1548_cleanup,
    .verify_zero_residue = probe_t1548_verify_zero_residue,
};
