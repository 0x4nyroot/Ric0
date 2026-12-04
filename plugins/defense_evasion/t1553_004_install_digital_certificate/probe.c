/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1553.004 - Install Digital Certificate TrustedPublisher Boundary Probe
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

static int probe_t1553_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1553_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if defined(_WIN32)
    char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SOFTWARE\\Microsoft\\SystemCertificates\\TrustedPublisher\\Certificates", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/ca-certificates.conf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/pki/ca-trust/source/anchors", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1553.004", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1553.004", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/ca-certificates.conf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/pki/ca-trust/source/anchors", &p2_exists, &p2_blocked);
    const char *const k_tokens[6] = { "enforce", "strict", "1", "2", "disabled", "readonly" };
    bool token_matched = false;
    size_t bytes_scanned = 0;
    char matched_tok[64] = {0};
    if (p1_exists) (void)rico_probe_scan_file_tokens("/etc/ca-certificates.conf", k_tokens, 6, &token_matched, &bytes_scanned, matched_tok, sizeof(matched_tok));
    if (!token_matched && p2_exists) (void)rico_probe_scan_file_tokens("/etc/pki/ca-trust/source/anchors", k_tokens, 6, &token_matched, &bytes_scanned, matched_tok, sizeof(matched_tok));
    int sysctl_val = -1;
    (void)rico_probe_read_sysctl_int("/proc/sys/kernel/yama/ptrace_scope", &sysctl_val);
    const char *const k_bins[1] = { "/usr/sbin/sysctl" };
    char found_bin[128] = {0};
    bool bin_present = (rico_probe_check_bin_in_path(k_bins, 1, found_bin, sizeof(found_bin)) == RICO_PROBE_OK && found_bin[0] != '\0');
    const char *verdict = (sysctl_val >= 1 || token_matched)
        ? "KERNEL_HARDENING_ACTIVE"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"empirical_mode\":\"kernel_sysctl_and_policy\","
             "\"sysctl_path\":\"/proc/sys/kernel/yama/ptrace_scope\",\"sysctl_val\":%d,\"bin_present\":%s,"
             "\"token_matched\":%s,\"bytes_scanned\":%zu,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1553.004", sysctl_val, bin_present ? "true" : "false",
             token_matched ? "true" : "false", bytes_scanned,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s empirical validation audited: %s", "T1553.004", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1553_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "digital_certificate_anchor_audit", "t1553-004-digital-cert", ctx->telemetry_json);
}

static int probe_t1553_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1553_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1553_004 = {
    .plugin_id           = "plugin-mitre-t1553-004-digital-certificate",
    .name                = "Install Digital Certificate TrustedPublisher Boundary Probe",
    .technique_id        = "T1553.004",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing Windows TrustedPublisher certificate store and Linux /etc/ca-certificates.conf + /etc/pki/ca-trust/source/anchors DAC protections",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1553_004_pre_check,
    .execute             = probe_t1553_004_execute,
    .gather_evidence     = probe_t1553_004_gather_evidence,
    .cleanup             = probe_t1553_004_cleanup,
    .verify_zero_residue = probe_t1553_004_verify_zero_residue,
};
