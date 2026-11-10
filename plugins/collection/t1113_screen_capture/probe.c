/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1113 - Screen Capture API Audit Probe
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

#include "rico_probe.h"

static int probe_t1113_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1113_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool fb_accessible = (access("/dev/fb0", R_OK) == 0);
    bool dri_accessible = (access("/dev/dri/card0", R_OK) == 0);
    const char *display = getenv("DISPLAY");
    const char *wayland = getenv("WAYLAND_DISPLAY");

    bool capture_surface_open = (fb_accessible || (display != NULL) || (wayland != NULL));
    const char *verdict = capture_surface_open ? "SCREEN_CAPTURE_SURFACE_DETECTED" : "SCREEN_CAPTURE_SURFACE_RESTRICTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"fb0_readable\":%s,\"dri_card0_readable\":%s,\"x11_display\":%s,\"wayland_display\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             fb_accessible ? "true" : "false", dri_accessible ? "true" : "false",
             display ? "true" : "false", wayland ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Screen capture surface audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1113_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "screen_capture_evidence", "t1113-screen-audit", ctx->telemetry_json);
}

static int probe_t1113_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1113_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1113 = {
    .plugin_id           = "plugin-mitre-t1113-screen-capture",
    .name                = "Screen Capture API Audit Probe",
    .technique_id        = "T1113",
    .tactic              = "collection",
    .description         = "In-memory atomic probe auditing screen framebuffer and display server access permissions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1113_pre_check,
    .execute             = probe_t1113_execute,
    .gather_evidence     = probe_t1113_gather_evidence,
    .cleanup             = probe_t1113_cleanup,
    .verify_zero_residue = probe_t1113_verify_zero_residue,
};
