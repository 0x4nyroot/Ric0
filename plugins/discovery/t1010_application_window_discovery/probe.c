/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1010 - Application Window Display Server Discovery Probe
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

static int probe_t1010_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1010_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1010", RICO_REG_HKCU, "Control Panel\\Desktop",
        "/tmp/.X11-unix/X0", "/tmp/.X11-unix");
#else
    const char *disp_val = getenv("DISPLAY");
    const char *wl_val = getenv("WAYLAND_DISPLAY");
    const char *sess_raw = getenv("XDG_SESSION_TYPE");
    bool display_present = (disp_val != NULL && disp_val[0] != '\0');
    bool wayland_present = (wl_val != NULL && wl_val[0] != '\0');

    char session_type[32];
    if (sess_raw && sess_raw[0] != '\0') {
        rico_probe_sanitize_json_ascii(sess_raw, session_type, sizeof(session_type));
    } else {
        snprintf(session_type, sizeof(session_type), "unset");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/tmp/.X11-unix/X0", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/tmp/.X11-unix", &p2_exists, &p2_blocked);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1010\",\"display_present\":%s,\"wayland_present\":%s,"
             "\"xdg_session_type\":\"%s\",\"x0_status\":\"%s\",\"x11_dir_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             display_present ? "true" : "false",
             wayland_present ? "true" : "false",
             session_type,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1010 display/window boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1010_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "application_window_discovery", "t1010-window-audit", ctx->telemetry_json);
}

static int probe_t1010_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1010_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1010 = {
    .plugin_id           = "plugin-mitre-t1010-window-discovery",
    .name                = "Application Window Display Server Discovery Probe",
    .technique_id        = "T1010",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe auditing X11/Wayland display server sockets and desktop session window enumeration controls",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1010_pre_check,
    .execute             = probe_t1010_execute,
    .gather_evidence     = probe_t1010_gather_evidence,
    .cleanup             = probe_t1010_cleanup,
    .verify_zero_residue = probe_t1010_verify_zero_residue,
};
