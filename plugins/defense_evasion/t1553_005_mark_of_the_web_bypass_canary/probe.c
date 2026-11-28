/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1553.005 - Mark-of-the-Web Bypass Zone.Identifier Policy Probe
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

static int probe_t1553_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1553_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t save_zone = 0;
    bool has_zone = (rico_probe_read_reg_dword(
        RICO_REG_HKCU,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments",
        "SaveZoneInformation",
        &save_zone) == 0);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKCU,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments");
    const char *verdict = (has_zone && save_zone == 1) ? "MOTW_ZONE_DISABLED" : rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1553.005\","
             "\"save_zone_info_present\":%s,\"save_zone_info_val\":%u,"
             "\"attachments_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             has_zone ? "true" : "false", (unsigned int)save_zone,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1553.005 Windows MOTW SaveZoneInformation audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/xdg/autostart", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/share/applications/mimeinfo.cache", &p2_exists, &p2_blocked);

    bool tmp_noexec_mounted = false;
    char mnt_buf[4096];
    size_t mnt_len = 0;
    if (rico_probe_read_text_bounded("/proc/mounts", mnt_buf, sizeof(mnt_buf), &mnt_len) == 0 && mnt_len > 0) {
        if (strstr(mnt_buf, " /tmp ") != NULL && strstr(mnt_buf, "noexec") != NULL) {
            tmp_noexec_mounted = true;
        }
    }
    rico_probe_secure_zero(mnt_buf, sizeof(mnt_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1553.005\",\"xdg_autostart_status\":\"%s\",\"mimeinfo_status\":\"%s\","
             "\"tmp_noexec_mounted\":%s,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             tmp_noexec_mounted ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1553.005 MOTW / MIME container handler boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1553_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "motw_bypass_policy_audit", "t1553-005-motw-bypass", ctx->telemetry_json);
}

static int probe_t1553_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1553_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1553_005 = {
    .plugin_id           = "plugin-mitre-t1553-005-motw-bypass",
    .name                = "Mark-of-the-Web Bypass Zone.Identifier Policy Probe",
    .technique_id        = "T1553.005",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing Windows SaveZoneInformation attachment policy and Linux MIME handler / mount noexec boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1553_005_pre_check,
    .execute             = probe_t1553_005_execute,
    .gather_evidence     = probe_t1553_005_gather_evidence,
    .cleanup             = probe_t1553_005_cleanup,
    .verify_zero_residue = probe_t1553_005_verify_zero_residue,
};
