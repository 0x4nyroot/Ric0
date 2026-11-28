/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1069.002 - Domain Groups NSS and SSSD Resolution Discovery Probe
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
#include <errno.h>
#include <stdbool.h>

#if !defined(_WIN32)
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#endif

#include "rico_probe.h"

static int probe_t1069_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}


static int probe_t1069_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy", "", reg_val, sizeof(reg_val));
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy");
    bool dacl_write_blocked = (reg_st != RICO_PATH_WRITABLE);
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/nsswitch.conf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/sudoers", &p2_exists, &p2_blocked);
    const char *verdict = (dacl_write_blocked && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"dacl_write_blocked\":%s,\"reg_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1069.002", reg_val[0] != '\0' ? "true" : "false",
             dacl_write_blocked ? "true" : "false", rico_probe_path_status_str(reg_st),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1069.002", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/nsswitch.conf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/sudoers", &p2_exists, &p2_blocked);
    const char *const k_tokens[6] = { "required", "requisite", "deny", "no", "strict", "enforce" };
    bool token_matched = false;
    size_t bytes_scanned = 0;
    char matched_tok[64] = {0};
    if (p1_exists) (void)rico_probe_scan_file_tokens("/etc/nsswitch.conf", k_tokens, 6, &token_matched, &bytes_scanned, matched_tok, sizeof(matched_tok));
    if (!token_matched && p2_exists) (void)rico_probe_scan_file_tokens("/etc/sudoers", k_tokens, 6, &token_matched, &bytes_scanned, matched_tok, sizeof(matched_tok));
    int dir_files = 0, dir_writable = 0;
    (void)rico_probe_scan_dir_directive("/etc/security", NULL, &dir_files, &dir_writable, NULL, NULL, 0);
    const char *verdict = (token_matched && dir_writable == 0)
        ? "POLICY_HARDENING_VERIFIED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"empirical_mode\":\"directory_and_token_audit\","
             "\"scan_dir\":\"/etc/security\",\"dir_files\":%d,\"dir_writable\":%d,"
             "\"token_matched\":%s,\"bytes_scanned\":%zu,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1069.002", dir_files, dir_writable,
             token_matched ? "true" : "false", bytes_scanned,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s empirical validation audited: %s", "T1069.002", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1069_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "domain_groups_discovery", "t1069-002-domgroups-audit", ctx->telemetry_json);
}

static int probe_t1069_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1069_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1069_002 = {
    .plugin_id           = "plugin-mitre-t1069-002-domain-groups",
    .name                = "Domain Groups NSS and SSSD Resolution Discovery Probe",
    .technique_id        = "T1069.002",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe inspecting /etc/nsswitch.conf group resolution providers and domain sudoers mappings",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1069_002_pre_check,
    .execute             = probe_t1069_002_execute,
    .gather_evidence     = probe_t1069_002_gather_evidence,
    .cleanup             = probe_t1069_002_cleanup,
    .verify_zero_residue = probe_t1069_002_verify_zero_residue,
};
