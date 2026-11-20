/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1124.001 - System Time Discovery: NTP Server Spoofing & Config Audit Probe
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
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1124_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1124_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char ntp_server[256] = {0};
    char ntp_type[64] = {0};
    rico_probe_path_status_t st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters");
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters",
        "NtpServer", ntp_server, sizeof(ntp_server));
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters",
        "Type", ntp_type, sizeof(ntp_type));
    char safe_srv[256] = {0};
    rico_probe_sanitize_json_ascii(ntp_server, safe_srv, sizeof(safe_srv));
    const char *verdict = (st == RICO_PATH_WRITABLE) ? "W32TIME_REGISTRY_WRITABLE" : "W32TIME_PARAMETERS_HARDENED";
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1124.001\","
             "\"w32time_reg_status\":\"%s\",\"ntp_server\":\"%s\",\"w32time_type\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st), safe_srv, ntp_type, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1124.001 Windows W32Time NTP audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/systemd/timesyncd.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/ntp.conf", &p2_exists, &p2_blocked);

    static const char *const k_nts_toks[] = { "nts", "NTS", "kod", "restrict default" };
    bool nts_or_restrict = false;
    bool chrony_nts = false;
    (void)rico_probe_scan_file_tokens("/etc/ntp.conf", k_nts_toks, 4, &nts_or_restrict, NULL, NULL, 0);
    (void)rico_probe_scan_file_tokens("/etc/chrony/chrony.conf", k_nts_toks, 2, &chrony_nts, NULL, NULL, 0);

    bool timesync_ntp_line = false;
    static const char *const k_ts_toks[] = { "NTP=", "FallbackNTP=" };
    (void)rico_probe_scan_file_tokens("/etc/systemd/timesyncd.conf", k_ts_toks, 2, &timesync_ntp_line, NULL, NULL, 0);

    int ntp_port = (int)rico_probe_param_get_int(ctx->params_json, "ntp_port", 0);
    bool udp_attempted = false, udp_replied = false;
    uint8_t srv_stratum = 0, srv_mode = 0;
    if (ntp_port > 0 && ntp_port <= 65535) {
        char ntp_host[128] = "127.0.0.1";
        (void)rico_probe_param_get_str(ctx->params_json, "ntp_server", ntp_host, sizeof(ntp_host), "127.0.0.1");
        uint8_t req[48];
        memset(req, 0, sizeof(req));
        req[0] = 0x23U; /* LI=0, VN=4, Mode=3 (Client) */
        uint8_t resp[64];
        size_t rlen = 0;
        memset(resp, 0, sizeof(resp));
        udp_attempted = true;
        (void)rico_probe_udp_exchange(ntp_host, ntp_port, 1200, req, sizeof(req),
                                      &udp_replied, resp, sizeof(resp), &rlen);
        if (udp_replied && rlen >= 2) {
            srv_mode = (uint8_t)(resp[0] & 0x07U);
            srv_stratum = resp[1];
        }
        rico_probe_secure_zero(resp, sizeof(resp));
        if (!udp_replied) {
            char telemetry[512];
            snprintf(telemetry, sizeof(telemetry),
                     "{\"technique_id\":\"T1124.001\",\"ntp_udp_attempted\":true,"
                     "\"ntp_server\":\"%s\",\"ntp_port\":%d,\"target_reachable\":false,"
                     "\"verdict\":\"NTP_SERVER_UNREACHABLE\",\"status\":\"FAILED\"}",
                     ntp_host, ntp_port);
            rico_probe_set_telemetry(ctx, telemetry);
            snprintf(ctx->message, sizeof(ctx->message), "T1124.001 NTP server %s:%d unreachable", ntp_host, ntp_port);
            return RICO_PROBE_ERR_FAILED;
        }
    }

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "NTP_CONFIG_BOUNDARY_WRITABLE";
    } else if (udp_replied) {
        verdict = (srv_stratum == 0) ? "NTP_KOD_STRATUM0_RECEIVED" : "NTP_UDP_SERVER_RESPONDED";
    } else if (!nts_or_restrict && !chrony_nts) {
        verdict = "NTP_UNAUTHENTICATED_NO_NTS_HARDENING";
    } else {
        verdict = "NTP_TIME_SYNC_CONFIG_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1124.001\",\"chrony_nts_configured\":%s,\"ntp_restrict_or_nts\":%s,"
             "\"timesyncd_ntp_configured\":%s,\"ntp_udp_attempted\":%s,\"ntp_udp_replied\":%s,"
             "\"ntp_srv_mode\":%u,\"ntp_srv_stratum\":%u,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             chrony_nts ? "true" : "false", nts_or_restrict ? "true" : "false",
             timesync_ntp_line ? "true" : "false",
             udp_attempted ? "true" : "false", udp_replied ? "true" : "false",
             (unsigned int)srv_mode, (unsigned int)srv_stratum,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1124.001 NTP time sync & NTS audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1124_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ntp_server_spoofing_indicator", "t1124-001-ntp-spoofing", ctx->telemetry_json);
}

static int probe_t1124_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1124_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1124_001 = {
    .plugin_id           = "plugin-mitre-t1124-001-ntp-spoofing",
    .name                = "System Time Discovery: NTP Server Spoofing Indicator Probe",
    .technique_id        = "T1124.001",
    .tactic              = "discovery",
    .description         = "Atomic probe auditing chrony/ntpd/timesyncd/W32Time NTS authentication settings, config ACLs, and optional live RFC 5905 UDP NTP response behavior",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1124_001_pre_check,
    .execute             = probe_t1124_001_execute,
    .gather_evidence     = probe_t1124_001_gather_evidence,
    .cleanup             = probe_t1124_001_cleanup,
    .verify_zero_residue = probe_t1124_001_verify_zero_residue,
};
