/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1543.001 - Launch Agent and User Daemon Persistence Audit Probe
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

static int probe_t1543_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static void t1543_001_canary_path(char *buf, size_t cap) {
#if defined(_WIN32)
    const char *tmp = getenv("TEMP");
    snprintf(buf, cap, "%s\\rico_t1543_001.plist", (tmp && tmp[0]) ? tmp : "C:\\Windows\\Temp");
#else
    snprintf(buf, cap, "/tmp/.rico_t1543_001_%ld.plist", (long)getpid());
#endif
}

static int probe_t1543_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1543.001\","
             "\"run_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1543.001 Windows Run registry audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/usr/lib/systemd/user", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/xdg/autostart", &p2_exists, &p2_blocked);

    int sd_user_files = 0, sd_user_writable = 0, xdg_files = 0, xdg_writable = 0;
    (void)rico_probe_scan_dir_directive("/usr/lib/systemd/user", "ExecStart=", &sd_user_files, &sd_user_writable, NULL, NULL, 0);
    (void)rico_probe_scan_dir_directive("/etc/xdg/autostart", "Exec=", &xdg_files, &xdg_writable, NULL, NULL, 0);

    bool user_daemon_dir_writable = false;
    const char *home = getenv("HOME");
    if (home && home[0] == '/') {
        char udir[512];
        if (snprintf(udir, sizeof(udir), "%s/.config/systemd/user", home) < (int)sizeof(udir) && access(udir, W_OK) == 0) {
            user_daemon_dir_writable = true;
        }
        if (snprintf(udir, sizeof(udir), "%s/Library/LaunchAgents", home) < (int)sizeof(udir) && access(udir, W_OK) == 0) {
            user_daemon_dir_writable = true;
        }
    }

    char canary_path[256] = {0};
    t1543_001_canary_path(canary_path, sizeof(canary_path));
    bool canary_staged = false;
    (void)rico_probe_stage_canary_file(
        canary_path,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>Label</key><string>com.rric00.canary</string></dict></plist>\n",
        &canary_staged);
    rico_probe_remove_canary_file(canary_path);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || sd_user_writable > 0 || xdg_writable > 0)
        ? "SYSTEM_USER_DAEMON_DIR_WRITABLE"
        : (user_daemon_dir_writable ? "USER_LAUNCH_DAEMON_DIR_WRITABLE"
                                    : (canary_staged ? "LAUNCH_AGENT_BOUNDARIES_HARDENED_CANARY_VERIFIED" : "LAUNCH_AGENT_BOUNDARIES_HARDENED"));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1543.001\",\"systemd_user_units\":%d,\"systemd_user_writable\":%d,"
             "\"xdg_autostart_files\":%d,\"xdg_writable\":%d,\"user_daemon_dir_writable\":%s,\"canary_roundtrip\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             sd_user_files, sd_user_writable, xdg_files, xdg_writable,
             user_daemon_dir_writable ? "true" : "false", canary_staged ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1543.001 user daemon/LaunchAgent audit (units=%d, xdg=%d): %s",
             sd_user_files, xdg_files, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1543_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "launch_agent_audit", "t1543-001-agent-audit", ctx->telemetry_json);
}

static int probe_t1543_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256] = {0};
    t1543_001_canary_path(canary_path, sizeof(canary_path));
    rico_probe_remove_canary_file(canary_path);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1543_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256] = {0};
    t1543_001_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (stat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        return RICO_PROBE_ERR_FAILED;
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1543_001 = {
    .plugin_id           = "plugin-mitre-t1543-001-launch-agent",
    .name                = "Launch Agent and User Daemon Persistence Audit Probe",
    .technique_id        = "T1543.001",
    .tactic              = "privilege_escalation",
    .description         = "In-situ atomic probe auditing user daemon/LaunchAgent directories and staging a reversible plist canary with zero residue",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1543_001_pre_check,
    .execute             = probe_t1543_001_execute,
    .gather_evidence     = probe_t1543_001_gather_evidence,
    .cleanup             = probe_t1543_001_cleanup,
    .verify_zero_residue = probe_t1543_001_verify_zero_residue,
};
