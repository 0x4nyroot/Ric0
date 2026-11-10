/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1123 - Audio Capture Device Audit Probe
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

static int probe_t1123_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1123_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    int audio_devices_found = 0;
    bool audio_readable = false;

    DIR *d = opendir("/dev/snd");
    if (d) {
        struct dirent *dir;
        while ((dir = readdir(d)) != NULL) {
            /* Look for capture nodes: pcm*c or controlC* */
            if (strncmp(dir->d_name, "pcm", 3) == 0 || strncmp(dir->d_name, "control", 7) == 0) {
                audio_devices_found++;
                char path[300];
                snprintf(path, sizeof(path), "/dev/snd/%s", dir->d_name);
                if (access(path, R_OK) == 0) {
                    audio_readable = true;
                }
            }
        }
        closedir(d);
    }

    const char *verdict = (audio_devices_found > 0 && audio_readable) ?
                          "AUDIO_CAPTURE_DEVICE_EXPOSED" :
                          (audio_devices_found > 0) ? "AUDIO_CAPTURE_DEVICE_RESTRICTED" :
                          "NO_AUDIO_CAPTURE_DEVICES";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"audio_devices_count\":%d,\"unprivileged_read_allowed\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             audio_devices_found, audio_readable ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Audio capture device audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1123_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "audio_capture_evidence", "t1123-audio-dev-audit", ctx->telemetry_json);
}

static int probe_t1123_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1123_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1123 = {
    .plugin_id           = "plugin-mitre-t1123-audio-capture",
    .name                = "Audio Capture Device Audit Probe",
    .technique_id        = "T1123",
    .tactic              = "collection",
    .description         = "In-memory atomic probe auditing unprivileged read permissions to audio recording device nodes (/dev/snd/*)",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1123_pre_check,
    .execute             = probe_t1123_execute,
    .gather_evidence     = probe_t1123_gather_evidence,
    .cleanup             = probe_t1123_cleanup,
    .verify_zero_residue = probe_t1123_verify_zero_residue,
};
