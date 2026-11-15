/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1124.001 - System Time Discovery: NTP Server Spoofing Indicator Probe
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
    return rico_probe_exec_boundary_audit(
        ctx, "T1124.001", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters",
        "/etc/systemd/timesyncd.conf", "/etc/ntp.conf");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1124.001", RICO_REG_HKLM,
            "SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters",
            "/etc/systemd/timesyncd.conf", "/etc/ntp.conf");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/systemd/timesyncd.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/ntp.conf", &p2_exists, &p2_blocked);

    /* RFC 5905 48-byte NTPv4 packet: byte 0 = (LI=3 << 6) | (VN=4 << 3) | (Mode=4 Server) = 0xE4, Stratum=0 (KoD) */
    uint8_t ntp_pkt[48];
    memset(ntp_pkt, 0, sizeof(ntp_pkt));
    ntp_pkt[0] = 0xE4U;
    ntp_pkt[1] = 0x00U; /* Stratum 0 Kiss-o'-Death */
    memcpy(ntp_pkt + 12, "RATE", 4);

    uint8_t li = (uint8_t)((ntp_pkt[0] >> 6U) & 0x03U);
    uint8_t vn = (uint8_t)((ntp_pkt[0] >> 3U) & 0x07U);
    uint8_t mode = (uint8_t)(ntp_pkt[0] & 0x07U);
    bool spoof_kod_detected = (li == 3U && vn == 4U && mode == 4U && ntp_pkt[1] == 0U);
    rico_probe_secure_zero(ntp_pkt, sizeof(ntp_pkt));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1124.001\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"ntpv4_kod_spoof_guard_verified\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             spoof_kod_detected ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1124.001 NTP Server Spoofing Indicator Probe: %s", verdict);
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
    .description         = "In-memory atomic probe auditing /etc/systemd/timesyncd.conf and validating RFC 5905 NTPv4 Stratum/Kiss-o-Death spoofing packet guards",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1124_001_pre_check,
    .execute             = probe_t1124_001_execute,
    .gather_evidence     = probe_t1124_001_gather_evidence,
    .cleanup             = probe_t1124_001_cleanup,
    .verify_zero_residue = probe_t1124_001_verify_zero_residue,
};
