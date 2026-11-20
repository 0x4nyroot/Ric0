/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1547.003 - W32Time Time Providers and NTP Daemon Config Audit Probe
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

static int probe_t1547_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1547_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t ntp_enabled = 0;
    (void)rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\NtpClient",
        "Enabled", &ntp_enabled);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\W32Time\\TimeProviders");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1547.003\","
             "\"ntp_client_enabled\":%u,\"time_providers_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)ntp_enabled, rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1547.003 Windows W32Time TimeProviders audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/systemd/timesyncd.conf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/chrony/chrony.conf", &p2_exists, &p2_blocked);

    static const char *const k_ntp[] = { "NTP=", "FallbackNTP=" };
    static const char *const k_chrony[] = { "pool ", "server ", "nts" };
    bool timesyncd_tok = false, chrony_tok = false;
    (void)rico_probe_scan_file_tokens("/etc/systemd/timesyncd.conf", k_ntp, 2, &timesyncd_tok, NULL, NULL, 0);
    (void)rico_probe_scan_file_tokens("/etc/chrony/chrony.conf", k_chrony, 3, &chrony_tok, NULL, NULL, 0);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked))
        ? "TIME_PROVIDER_CONFIG_WRITABLE"
        : "TIME_PROVIDER_BOUNDARIES_HARDENED";

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1547.003\",\"timesyncd_ntp_configured\":%s,\"chrony_pool_configured\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             timesyncd_tok ? "true" : "false", chrony_tok ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1547.003 Time provider config audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1547_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "time_provider_audit", "t1547-003-timeprov-audit", ctx->telemetry_json);
}

static int probe_t1547_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1547_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1547_003 = {
    .plugin_id           = "plugin-mitre-t1547-003-time-providers",
    .name                = "W32Time Time Providers and NTP Daemon Config Audit Probe",
    .technique_id        = "T1547.003",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing W32Time TimeProviders registry DACLs and Linux timesyncd/chrony config write protection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1547_003_pre_check,
    .execute             = probe_t1547_003_execute,
    .gather_evidence     = probe_t1547_003_gather_evidence,
    .cleanup             = probe_t1547_003_cleanup,
    .verify_zero_residue = probe_t1547_003_verify_zero_residue,
};
