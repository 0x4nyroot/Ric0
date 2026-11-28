/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1546.001 - Event Triggered Execution: File Association & XDG Mimeapps Hijacking Audit Probe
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
#if !defined(_WIN32)
#include <unistd.h>
#endif

#include "rico_probe.h"

static int probe_t1546_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char exe_handler[256] = {0}, txt_progid[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKCR, ".exe", "", exe_handler, sizeof(exe_handler));
    (void)rico_probe_read_reg_str(
        RICO_REG_HKCU,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\.txt\\UserChoice",
        "ProgId", txt_progid, sizeof(txt_progid));
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(RICO_REG_HKCR, "exefile\\shell\\open\\command");
    const char *verdict = (reg_st == RICO_PATH_WRITABLE)
        ? "FILE_ASSOC_HKCR_WRITABLE_HIJACK_RISK"
        : ((strcmp(exe_handler, "exefile") != 0 && exe_handler[0] != '\0')
            ? "EXE_FILE_ASSOC_MODIFIED"
            : "FILE_ASSOCIATION_BOUNDARY_INTACT");
    char safe_exe[256] = {0}, safe_txt[256] = {0};
    rico_probe_sanitize_json_ascii(exe_handler, safe_exe, sizeof(safe_exe));
    rico_probe_sanitize_json_ascii(txt_progid, safe_txt, sizeof(safe_txt));
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1546.001\","
             "\"hkcr_exe_handler\":\"%s\",\"txt_progid\":\"%s\",\"reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_exe, safe_txt, rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1546.001 Windows file association audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/usr/share/applications/mimeinfo.cache", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/xdg/mimeapps.list", &p2_exists, &p2_blocked);

    const char *mime_toks[] = { "x-scheme-handler/", "application/", ".desktop" };
    bool mime_mappings_found = false;
    size_t mime_bytes = 0;
    (void)rico_probe_scan_file_tokens("/usr/share/applications/mimeinfo.cache", mime_toks, 3, &mime_mappings_found, &mime_bytes, NULL, 0);

    bool user_mime_writable = false;
    const char *home = getenv("HOME");
    if (home && home[0] == '/') {
        char user_mime[512];
        if (snprintf(user_mime, sizeof(user_mime), "%s/.config/mimeapps.list", home) < (int)sizeof(user_mime)) {
            if (access(user_mime, W_OK) == 0) user_mime_writable = true;
        }
    }

    int desktop_files = 0, desktop_writable = 0;
    (void)rico_probe_scan_dir_directive("/usr/share/applications", NULL, &desktop_files, &desktop_writable, NULL, NULL, 0);

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || desktop_writable > 0) {
        verdict = "SYSTEM_MIME_ASSOC_WRITABLE_EXPOSURE";
    } else if (user_mime_writable) {
        verdict = "USER_MIMEAPPS_WRITABLE_OVERRIDE";
    } else {
        verdict = "FILE_ASSOCIATION_BOUNDARY_INTACT";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1546.001\",\"mime_mappings_found\":%s,\"mimeinfo_bytes\":%zu,"
             "\"system_desktop_files\":%d,\"system_desktop_writable\":%d,\"user_mimeapps_writable\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             mime_mappings_found ? "true" : "false", mime_bytes,
             desktop_files, desktop_writable, user_mime_writable ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1546.001 File association audit (desktop_files=%d, writable=%d): %s",
             desktop_files, desktop_writable, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1546_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "file_association_hijacking_audit", "t1546-001-file-association", ctx->telemetry_json);
}

static int probe_t1546_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1546_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1546_001 = {
    .plugin_id           = "plugin-mitre-t1546-001-file-association",
    .name                = "Event Triggered Execution: Change Default File Association Boundary Probe",
    .technique_id        = "T1546.001",
    .tactic              = "persistence",
    .description         = "Empirical probe auditing XDG mimeinfo.cache/mimeapps.list/.desktop directories on Linux and HKCR/UserChoice associations on Windows",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1546_001_pre_check,
    .execute             = probe_t1546_001_execute,
    .gather_evidence     = probe_t1546_001_gather_evidence,
    .cleanup             = probe_t1546_001_cleanup,
    .verify_zero_residue = probe_t1546_001_verify_zero_residue,
};
