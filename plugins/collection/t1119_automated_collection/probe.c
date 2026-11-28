/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1119 - Automated Collection Script Indicator Probe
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
#include <time.h>

#include "rico_probe.h"

static int probe_t1119_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1119_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    uint64_t start_ms = rico_probe_now_ms();

    char custom_dir[256] = {0};
    (void)rico_probe_param_get_str(ctx->params_json, "target_path", custom_dir, sizeof(custom_dir), "");
    const char *scan_dir = (custom_dir[0] != '\0') ? custom_dir : "/tmp";
#if defined(_WIN32)
    if (custom_dir[0] == '\0') {
        const char *win_tmp = getenv("TEMP");
        if (win_tmp && win_tmp[0]) scan_dir = win_tmp;
    }
#endif

    int scanned_count = 0;
    int regular_files = 0;
    bool dir_opened = false;
    DIR *d = opendir(scan_dir);
    if (d) {
        dir_opened = true;
        const struct dirent *dir;
        while ((dir = readdir(d)) != NULL) {
            if (strcmp(dir->d_name, ".") == 0 || strcmp(dir->d_name, "..") == 0) {
                continue;
            }
            scanned_count++;
            char full_path[512];
            snprintf(full_path, sizeof(full_path), "%.300s/%.190s", scan_dir, dir->d_name);
            struct stat st;
            if (stat(full_path, &st) == 0 && S_ISREG(st.st_mode)) {
                regular_files++;
            }
            if (scanned_count >= 100) break;
        }
        closedir(d);
    }

    uint64_t end_ms = rico_probe_now_ms();
    long elapsed_ms = (end_ms >= start_ms) ? (long)(end_ms - start_ms) : 0L;

    const char *verdict = !dir_opened ? "TARGET_DIRECTORY_INACCESSIBLE"
                        : (scanned_count > 0) ? "DIRECTORY_COLLECTION_ENUMERATION_SUCCEEDED"
                        : "TARGET_DIRECTORY_EMPTY";

    char safe_dir[256];
    rico_probe_sanitize_json_ascii(scan_dir, safe_dir, sizeof(safe_dir));

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_directory\":\"%s\",\"directory_opened\":%s,"
             "\"scanned_entries\":%d,\"regular_files\":%d,"
             "\"elapsed_ms\":%ld,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_dir, dir_opened ? "true" : "false",
             scanned_count, regular_files, elapsed_ms, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1119 collection audit (%.120s): %d entries (%d regular) in %ld ms",
             safe_dir, scanned_count, regular_files, elapsed_ms);
    return RICO_PROBE_OK;
}

static int probe_t1119_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "automated_collection_evidence", "t1119-scan-audit", ctx->telemetry_json);
}

static int probe_t1119_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1119_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1119 = {
    .plugin_id           = "plugin-mitre-t1119-automated-collection",
    .name                = "Automated Collection Script Indicator Probe",
    .technique_id        = "T1119",
    .tactic              = "collection",
    .description         = "In-memory atomic probe measuring directory traversal permissions, entry/regular-file counts, and collection latency across target_path",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1119_pre_check,
    .execute             = probe_t1119_execute,
    .gather_evidence     = probe_t1119_gather_evidence,
    .cleanup             = probe_t1119_cleanup,
    .verify_zero_residue = probe_t1119_verify_zero_residue,
};
