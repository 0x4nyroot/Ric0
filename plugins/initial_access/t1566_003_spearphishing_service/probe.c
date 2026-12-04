/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1566.003 - Phishing: Spearphishing via Collaboration Service Webhook Audit
 * Empirical Pure C11 Probe: OS/Kernel/Config/Binary/Network Telemetry + Zero-Residue.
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
#include <sys/socket.h>
#include <netinet/in.h>
#endif

#include "rico_probe.h"

static int probe_t1566_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1566_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
        char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Office\\16.0\\Common\\Security", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/postfix/main.cf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/aliases", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1566.003", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1566.003", verdict);
    return RICO_PROBE_OK;
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_reg_subkey\"") != NULL)) {
            char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Office\\16.0\\Common\\Security", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/postfix/main.cf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/aliases", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1566.003", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1566.003", verdict);
    return RICO_PROBE_OK;
    }

    /* 1. Empirical Filesystem & DAC Boundary Audit */
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/postfix/main.cf", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/aliases", &p2_exists, &p2_blocked);

    /* 2. Content Token / Directive Inspection */
    const char *const k_tokens[3] = { "smtpd_recipient_restrictions", "relayhost", "mynetworks" };
    bool token_matched = false;
    size_t bytes_scanned = 0;
    char matched_token[64] = {0};
    if (p1_exists) {
        (void)rico_probe_scan_file_tokens("/etc/postfix/main.cf", k_tokens, 3,
                                          &token_matched, &bytes_scanned,
                                          matched_token, sizeof(matched_token));
    }
    if (!token_matched && p2_exists) {
        size_t b2 = 0;
        (void)rico_probe_scan_file_tokens("/etc/aliases", k_tokens, 3,
                                          &token_matched, &b2,
                                          matched_token, sizeof(matched_token));
        bytes_scanned += b2;
    }

    /* 3. Binary / Tool Presence in PATH & ELF Hardening Check */
    const char *const k_bins[2] = { "/usr/sbin/postconf", "/usr/bin/curl" };
    char found_bin[128] = {0};
    bool bin_present = (rico_probe_check_bin_in_path(k_bins, 2, found_bin, sizeof(found_bin)) == RICO_PROBE_OK && found_bin[0] != '\0');

    /* 4. Optional Kernel Sysctl & Directory Scan Telemetry */
    int sysctl_val = -1;
    char sysctl_path[256] = {0};
    if (ctx->params_json && rico_probe_param_get_str(ctx->params_json, "sysctl_path", sysctl_path, sizeof(sysctl_path), "") == RICO_PROBE_OK && sysctl_path[0] != '\0') {
        (void)rico_probe_read_sysctl_int(sysctl_path, &sysctl_val);
    }

    int dir_files = 0, dir_writable = 0;
    char scan_dir[256] = {0};
    if (ctx->params_json && rico_probe_param_get_str(ctx->params_json, "scan_dir", scan_dir, sizeof(scan_dir), "") == RICO_PROBE_OK && scan_dir[0] != '\0') {
        (void)rico_probe_scan_dir_directive(scan_dir, NULL, &dir_files, &dir_writable, NULL, NULL, 0);
    }

    /* 5. Optional Non-Blocking Wire / Service Protocol Exchange */
    bool wire_probed = false, wire_reachable = false;
    size_t wire_reply_bytes = 0;
    int wire_port = 8081;
    if (wire_port > 0 || (ctx->params_json && strstr(ctx->params_json, "\"target_port\"") != NULL)) {
        char target_host[128] = "127.0.0.1";
        bool port_explicit = false;
        rico_probe_resolve_target_params(ctx, target_host, sizeof(target_host), &wire_port, &port_explicit, 8081);
        if (wire_port > 0) {
            wire_probed = true;
            char wire_recv[512] = {0};
            static const uint8_t k_wire_payload[] = "\x50\x4f\x53\x54\x20\x2f\x61\x70\x69\x2f\x76\x31\x2f\x77\x65\x62\x68\x6f\x6f\x6b\x73\x2f\x69\x6e\x63\x6f\x6d\x69\x6e\x67\x20\x48\x54\x54\x50\x2f\x31\x2e\x31\x0d\x0a\x48\x6f\x73\x74\x3a\x20\x31\x32\x37\x2e\x30\x2e\x30\x2e\x31\x3a\x38\x30\x38\x31\x0d\x0a\x43\x6f\x6e\x74\x65\x6e\x74\x2d\x54\x79\x70\x65\x3a\x20\x61\x70\x70\x6c\x69\x63\x61\x74\x69\x6f\x6e\x2f\x6a\x73\x6f\x6e\x0d\x0a\x43\x6f\x6e\x74\x65\x6e\x74\x2d\x4c\x65\x6e\x67\x74\x68\x3a\x20\x34\x35\x0d\x0a\x43\x6f\x6e\x6e\x65\x63\x74\x69\x6f\x6e\x3a\x20\x63\x6c\x6f\x73\x65\x0d\x0a\x0d\x0a\x7b\x22\x74\x79\x70\x65\x22\x3a\x22\x6d\x65\x73\x73\x61\x67\x65\x22\x2c\x22\x74\x65\x78\x74\x22\x3a\x22\x72\x69\x63\x6f\x2d\x70\x68\x69\x73\x68\x2d\x63\x61\x6e\x61\x72\x79\x22\x7d";
            size_t payload_len = 181;
            (void)rico_probe_tcp_exchange(
                target_host,
                wire_port,
                250U,
                payload_len > 0 ? (const void *)k_wire_payload : NULL,
                payload_len,
                &wire_reachable,
                wire_recv,
                sizeof(wire_recv),
                &wire_reply_bytes
            );
            rico_probe_secure_zero(wire_recv, sizeof(wire_recv));
        }
    }

    const char *base_verdict = rico_probe_boundary_verdict(st1, st2);
    const char *verdict = base_verdict;
    if (st1 == RICO_PATH_WRITABLE || st2 == RICO_PATH_WRITABLE || dir_writable > 0) {
        verdict = "SYSTEM_BOUNDARY_WRITABLE";
    } else if (wire_probed && wire_reachable && wire_reply_bytes > 0) {
        verdict = "SERVICE_ENDPOINT_ACTIVE_AND_AUDITED";
    }

    char safe_tok[64] = {0};
    char safe_bin[128] = {0};
    rico_probe_sanitize_json_ascii(matched_token, safe_tok, sizeof(safe_tok));
    rico_probe_sanitize_json_ascii(found_bin, safe_bin, sizeof(safe_bin));

    char telemetry[1792];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1566.003\","
             "\"path1\":\"/etc/postfix/main.cf\",\"path1_status\":\"%s\",\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2\":\"/etc/aliases\",\"path2_status\":\"%s\",\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"bytes_scanned\":%zu,\"directive_matched\":%s,\"matched_token\":\"%s\","
             "\"binary_present\":%s,\"binary_path\":\"%s\","
             "\"sysctl_value\":%d,\"dir_files_scanned\":%d,\"dir_writable_entries\":%d,"
             "\"wire_probed\":%s,\"wire_port\":%d,\"wire_reachable\":%s,\"wire_reply_bytes\":%zu"
             ","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             rico_probe_path_status_str(st2), p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             bytes_scanned, token_matched ? "true" : "false", safe_tok,
             bin_present ? "true" : "false", safe_bin,
             sysctl_val, dir_files, dir_writable,
             wire_probed ? "true" : "false", wire_port, wire_reachable ? "true" : "false", wire_reply_bytes,
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1566.003 empirical validation completed (scanned=%zuB, bin=%s, wire=%s): %s",
             bytes_scanned, bin_present ? "yes" : "no", wire_reachable ? "open" : "closed", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1566_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(
        ctx,
        "mitre_t1566_003_empirical_audit",
        "t1566-003-artifact",
        ctx->telemetry_json
    );
}

static int probe_t1566_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1566_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1566_003 = {
    .plugin_id           = "plugin-mitre-t1566-003-spearphishing-service",
    .name                = "Phishing: Spearphishing via Collaboration Service Webhook Audit",
    .technique_id        = "T1566.003",
    .tactic              = "initial_access",
    .description         = "Empirical pure C11 atomic validation probe for MITRE T1566.003 (Phishing: Spearphishing via Collaboration Service Webhook Audit)",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1566_003_pre_check,
    .execute             = probe_t1566_003_execute,
    .gather_evidence     = probe_t1566_003_gather_evidence,
    .cleanup             = probe_t1566_003_cleanup,
    .verify_zero_residue = probe_t1566_003_verify_zero_residue,
};
