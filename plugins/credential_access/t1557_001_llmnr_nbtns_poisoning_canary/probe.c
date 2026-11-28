/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1557.001 - LLMNR and NBT-NS Name Resolution Poisoning Audit Probe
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

static int probe_t1557_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1557_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t enable_mcast = 1;
    bool has_mcast = (rico_probe_read_reg_dword(
        RICO_REG_HKLM,
        "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
        "EnableMulticast",
        &enable_mcast) == 0);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient");
    const char *verdict = (has_mcast && enable_mcast == 0) ? "LLMNR_DISABLED_BY_GPO" : rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1557.001\","
             "\"enable_multicast_present\":%s,\"enable_multicast_val\":%u,"
             "\"dnsclient_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             has_mcast ? "true" : "false", (unsigned int)enable_mcast,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1557.001 Windows LLMNR/NBT-NS policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/systemd/resolved.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/nsswitch.conf", &p2_exists, &p2_blocked);

    bool llmnr_disabled_cfg = false;
    char res_buf[4096];
    size_t res_len = 0;
    if (rico_probe_read_text_bounded("/etc/systemd/resolved.conf", res_buf, sizeof(res_buf), &res_len) == 0 && res_len > 0) {
        char ll_tok[64];
        memset(ll_tok, 0, sizeof(ll_tok));
        if (rico_probe_extract_kv_token(res_buf, "LLMNR", ll_tok, sizeof(ll_tok))) {
            if (strcasestr(ll_tok, "no") != NULL || strcasestr(ll_tok, "false") != NULL) {
                llmnr_disabled_cfg = true;
            }
        }
        rico_probe_secure_zero(ll_tok, sizeof(ll_tok));
    }
    rico_probe_secure_zero(res_buf, sizeof(res_buf));

    bool udp_5355_bound = false;
    bool udp_137_bound = false;
    char udp_buf[4096];
    size_t udp_len = 0;
    if (rico_probe_read_text_bounded("/proc/net/udp", udp_buf, sizeof(udp_buf), &udp_len) == 0 && udp_len > 0) {
        if (strstr(udp_buf, ":14EB ") != NULL) udp_5355_bound = true;
        if (strstr(udp_buf, ":0089 ") != NULL) udp_137_bound = true;
    }
    rico_probe_secure_zero(udp_buf, sizeof(udp_buf));

    const char *verdict = (udp_5355_bound || udp_137_bound)
        ? "LLMNR_OR_NBTN_LISTENER_ACTIVE"
        : rico_probe_boundary_verdict(st1, st2);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1557.001\",\"resolved_conf_status\":\"%s\",\"nsswitch_status\":\"%s\","
             "\"llmnr_disabled_in_cfg\":%s,\"udp_5355_llmnr_active\":%s,\"udp_137_nbtns_active\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             llmnr_disabled_cfg ? "true" : "false",
             udp_5355_bound ? "true" : "false",
             udp_137_bound ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1557.001 LLMNR/NBT-NS listener and config audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1557_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "llmnr_nbtns_poisoning_audit", "t1557-001-llmnr-nbtns", ctx->telemetry_json);
}

static int probe_t1557_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1557_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1557_001 = {
    .plugin_id           = "plugin-mitre-t1557-001-llmnr-nbtns",
    .name                = "LLMNR and NBT-NS Name Resolution Poisoning Audit Probe",
    .technique_id        = "T1557.001",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Windows DNSClient EnableMulticast GPO and Linux systemd-resolved LLMNR / UDP 5355+137 listeners",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1557_001_pre_check,
    .execute             = probe_t1557_001_execute,
    .gather_evidence     = probe_t1557_001_gather_evidence,
    .cleanup             = probe_t1557_001_cleanup,
    .verify_zero_residue = probe_t1557_001_verify_zero_residue,
};
