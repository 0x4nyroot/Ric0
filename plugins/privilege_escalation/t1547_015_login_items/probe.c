/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1547.015 - Login Items XDG Autostart Canary Probe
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

static int probe_t1547_015_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static void t1547_015_canary_path(char *buf, size_t cap) {
#if defined(_WIN32)
    const char *tmp = getenv("TEMP");
    snprintf(buf, cap, "%s\\rico_t1547_015.desktop", (tmp && tmp[0]) ? tmp : "C:\\Windows\\Temp");
#else
    snprintf(buf, cap, "/tmp/.rico_t1547_015_%ld.desktop", (long)getpid());
#endif
}

static int probe_t1547_015_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1547.015\","
             "\"startup_approved_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1547.015 Windows StartupApproved Run audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/xdg/autostart", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/share/autostart", &p2_exists, &p2_blocked);

    int xdg_files = 0, xdg_writable = 0, usr_files = 0, usr_writable = 0;
    (void)rico_probe_scan_dir_directive("/etc/xdg/autostart", "Exec=", &xdg_files, &xdg_writable, NULL, NULL, 0);
    (void)rico_probe_scan_dir_directive("/usr/share/autostart", "Exec=", &usr_files, &usr_writable, NULL, NULL, 0);

    bool user_autostart_writable = false;
    const char *home = getenv("HOME");
    if (home && home[0] == '/') {
        char udir[512];
        if (snprintf(udir, sizeof(udir), "%s/.config/autostart", home) < (int)sizeof(udir) && access(udir, W_OK) == 0) {
            user_autostart_writable = true;
        }
    }

    char canary_path[256] = {0};
    t1547_015_canary_path(canary_path, sizeof(canary_path));
    bool canary_staged = false;
    (void)rico_probe_stage_canary_file(
        canary_path,
        "[Desktop Entry]\nType=Application\nName=Rric00Canary\nExec=/bin/true\n",
        &canary_staged);
    rico_probe_remove_canary_file(canary_path);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || xdg_writable > 0 || usr_writable > 0)
        ? "SYSTEM_XDG_AUTOSTART_WRITABLE"
        : (user_autostart_writable ? "USER_AUTOSTART_DIR_WRITABLE"
                                   : (canary_staged ? "LOGIN_ITEMS_BOUNDARIES_HARDENED_CANARY_VERIFIED" : "LOGIN_ITEMS_BOUNDARIES_HARDENED"));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1547.015\",\"xdg_autostart_files\":%d,\"xdg_writable\":%d,"
             "\"usr_autostart_files\":%d,\"usr_writable\":%d,\"user_autostart_writable\":%s,\"canary_roundtrip\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             xdg_files, xdg_writable, usr_files, usr_writable,
             user_autostart_writable ? "true" : "false", canary_staged ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1547.015 XDG autostart login items audit (xdg=%d, usr=%d): %s",
             xdg_files, usr_files, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1547_015_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "login_items_audit", "t1547-015-loginitems-audit", ctx->telemetry_json);
}

static int probe_t1547_015_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256] = {0};
    t1547_015_canary_path(canary_path, sizeof(canary_path));
    rico_probe_remove_canary_file(canary_path);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1547_015_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256] = {0};
    t1547_015_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (stat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        return RICO_PROBE_ERR_FAILED;
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1547_015 = {
    .plugin_id           = "plugin-mitre-t1547-015-login-items",
    .name                = "Login Items XDG Autostart Canary Probe",
    .technique_id        = "T1547.015",
    .tactic              = "privilege_escalation",
    .description         = "In-situ atomic probe auditing XDG autostart login item permissions and staging an ephemeral desktop entry canary with rollback",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1547_015_pre_check,
    .execute             = probe_t1547_015_execute,
    .gather_evidence     = probe_t1547_015_gather_evidence,
    .cleanup             = probe_t1547_015_cleanup,
    .verify_zero_residue = probe_t1547_015_verify_zero_residue,
};
