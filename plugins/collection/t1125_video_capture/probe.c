/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1125 - Video Capture Device Audit Probe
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
#include <dirent.h>

#include "rico_probe.h"

static int probe_t1125_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1125_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    int video_devices_found = 0;
    bool video_readable = false;

    DIR *d = opendir("/dev");
    if (d) {
        struct dirent *dir;
        while ((dir = readdir(d)) != NULL) {
            if (strncmp(dir->d_name, "video", 5) == 0) {
                video_devices_found++;
                char path[300];
                snprintf(path, sizeof(path), "/dev/%s", dir->d_name);
                if (access(path, R_OK) == 0) {
                    video_readable = true;
                }
            }
        }
        closedir(d);
    }

    const char *verdict = (video_devices_found > 0 && video_readable) ?
                          "VIDEO_CAPTURE_DEVICE_EXPOSED" :
                          (video_devices_found > 0) ? "VIDEO_CAPTURE_DEVICE_RESTRICTED" :
                          "NO_VIDEO_CAPTURE_DEVICES";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"video_devices_count\":%d,\"unprivileged_read_allowed\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             video_devices_found, video_readable ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Video capture device audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1125_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "video_capture_evidence", "t1125-video-dev-audit", ctx->telemetry_json);
}

static int probe_t1125_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1125_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1125 = {
    .plugin_id           = "plugin-mitre-t1125-video-capture",
    .name                = "Video Capture Device Audit Probe",
    .technique_id        = "T1125",
    .tactic              = "collection",
    .description         = "In-memory atomic probe auditing unprivileged access permissions to video capture endpoints (/dev/video*)",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1125_pre_check,
    .execute             = probe_t1125_execute,
    .gather_evidence     = probe_t1125_gather_evidence,
    .cleanup             = probe_t1125_cleanup,
    .verify_zero_residue = probe_t1125_verify_zero_residue,
};
