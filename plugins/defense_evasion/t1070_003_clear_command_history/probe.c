/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1070.003 - Clear Command History Environment Evasion Audit Probe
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

#include "rico_probe.h"

static int probe_t1070_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1070_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *appdata = getenv("APPDATA");
    bool hist_present = false;
    if (appdata) {
        char ps_hist[MAX_PATH] = {0};
        snprintf(ps_hist, sizeof(ps_hist), "%s\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt", appdata);
        hist_present = (access(ps_hist, 0) == 0);
    }
    const char *verdict = hist_present ? "HISTFILE_LOGGING_INTACT" : "HISTFILE_DIVERTED_TO_DEVNULL";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"ps_history_exists\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             hist_present ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "PowerShell PSReadLine history logging evaluated: %s", verdict);
    return RICO_PROBE_OK;
#else
    const char *histfile = getenv("HISTFILE");
    const char *histsize = getenv("HISTSIZE");
    bool points_to_devnull = (histfile != NULL && strcmp(histfile, "/dev/null") == 0);
    bool histsize_zero = (histsize != NULL && strcmp(histsize, "0") == 0);

    /* Also inspect ~/.bash_history symlink redirect to /dev/null */
    const char *home = getenv("HOME");
    bool bash_hist_diverted = false;
    if (home) {
        char hist_path[256];
        snprintf(hist_path, sizeof(hist_path), "%s/.bash_history", home);
        char link_target[128] = {0};
        ssize_t len = readlink(hist_path, link_target, sizeof(link_target) - 1);
        if (len > 0) {
            link_target[len] = '\0';
            if (strcmp(link_target, "/dev/null") == 0) {
                bash_hist_diverted = true;
            }
        }
    }

    bool impaired = (points_to_devnull || histsize_zero || bash_hist_diverted);
    const char *verdict = (!impaired) ? "HISTFILE_LOGGING_INTACT" : "HISTFILE_DIVERTED_TO_DEVNULL";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"histfile_diverted\":%s,\"histsize_zero\":%s,\"symlink_diverted\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             points_to_devnull ? "true" : "false", histsize_zero ? "true" : "false",
             bash_hist_diverted ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Command history impairment audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1070_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "history_tamper_canary", "histfile-env-audit", ctx->telemetry_json);
}

static int probe_t1070_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1070_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1070_003 = {
    .plugin_id           = "plugin-mitre-t1070-003-history-canary",
    .name                = "Clear Command History Environment Evasion Audit Probe",
    .technique_id        = "T1070.003",
    .tactic              = "defense_evasion",
    .description         = "In-memory audit of HISTFILE and HISTSIZE environment variable tampering controls",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1070_003_pre_check,
    .execute             = probe_t1070_003_execute,
    .gather_evidence     = probe_t1070_003_gather_evidence,
    .cleanup             = probe_t1070_003_cleanup,
    .verify_zero_residue = probe_t1070_003_verify_zero_residue,
};
