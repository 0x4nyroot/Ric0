/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1547.013 - Boot or Logon Autostart Execution: XDG Autostart Entries Directory Audit Probe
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
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1547_013_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s (Linux-only)", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1547_013_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(__linux__)
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/xdg/autostart", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/share/gnome/autostart", &p2_exists, &p2_blocked);

    int xdg_files = 0, xdg_writable = 0;
    bool exec_directive_found = false;
    char matched_entry[128] = {0};
    (void)rico_probe_scan_dir_directive("/etc/xdg/autostart", "Exec=", &xdg_files, &xdg_writable, &exec_directive_found, matched_entry, sizeof(matched_entry));

    int user_files = 0, user_writable = 0;
    const char *home = getenv("HOME");
    if (home && home[0] == '/') {
        char user_xdg[512];
        if (snprintf(user_xdg, sizeof(user_xdg), "%s/.config/autostart", home) < (int)sizeof(user_xdg)) {
            (void)rico_probe_scan_dir_directive(user_xdg, "Exec=", &user_files, &user_writable, NULL, NULL, 0);
        }
    }

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || xdg_writable > 0) {
        verdict = "SYSTEM_XDG_AUTOSTART_WRITABLE_EXPOSURE";
    } else if (user_writable > 0) {
        verdict = "USER_XDG_AUTOSTART_WRITABLE_PRESENT";
    } else {
        verdict = "XDG_AUTOSTART_BOUNDARIES_INTACT";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1547.013\",\"system_xdg_files\":%d,\"system_xdg_writable\":%d,"
             "\"exec_directive_found\":%s,\"first_matched_entry\":\"%s\","
             "\"user_xdg_files\":%d,\"user_xdg_writable\":%d,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             xdg_files, xdg_writable, exec_directive_found ? "true" : "false", matched_entry,
             user_files, user_writable,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1547.013 XDG autostart audit (sys_files=%d, writable=%d, user_files=%d): %s",
             xdg_files, xdg_writable, user_files, verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message), "T1547.013 targets Linux XDG desktop autostart");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1547_013_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "xdg_autostart_entries_audit", "t1547-013-xdg-autostart", ctx->telemetry_json);
}

static int probe_t1547_013_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1547_013_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1547_013 = {
    .plugin_id           = "plugin-mitre-t1547-013-xdg-autostart",
    .name                = "Boot or Logon Autostart Execution: XDG Autostart Entries Desktop Boundary Probe",
    .technique_id        = "T1547.013",
    .tactic              = "persistence",
    .description         = "Linux-specific atomic probe iterating /etc/xdg/autostart and ~/.config/autostart desktop files for Exec= triggers and writable entries",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1547_013_pre_check,
    .execute             = probe_t1547_013_execute,
    .gather_evidence     = probe_t1547_013_gather_evidence,
    .cleanup             = probe_t1547_013_cleanup,
    .verify_zero_residue = probe_t1547_013_verify_zero_residue,
};
