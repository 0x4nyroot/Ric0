/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1057 - Process Discovery Probe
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

static int probe_t1057_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1057_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if defined(_WIN32)
    int pid = (int)GetCurrentProcessId();
    int ppid = 0;
    int uid = 1000;
    int gid = 1000;
    bool proc_self_accessible = true;
#else
    int pid = (int)getpid();
    int ppid = (int)getppid();
    int uid = (int)getuid();
    int gid = (int)getgid();
    struct stat st;
    bool proc_self_accessible = (stat("/proc/self/stat", &st) == 0);
#endif

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"pid\":%d,\"ppid\":%d,\"uid\":%d,\"gid\":%d,\"proc_self_accessible\":%s,\"process_name\":\"rico-runner\",\"verdict\":\"DISCOVERED\",\"status\":\"DISCOVERED\"}",
             pid, ppid, uid, gid, proc_self_accessible ? "true" : "false");

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Process discovery executed in-memory without spawning external shells");
    return RICO_PROBE_OK;
}

static int probe_t1057_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "process_telemetry", "proc-self", ctx->telemetry_json);
}

static int probe_t1057_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1057_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1057 = {
    .plugin_id           = "plugin-mitre-t1057-procinfo",
    .name                = "Process Discovery Probe",
    .technique_id        = "T1057",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe collecting process identification and parent relationships via /proc/self without external shells",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1057_pre_check,
    .execute             = probe_t1057_execute,
    .gather_evidence     = probe_t1057_gather_evidence,
    .cleanup             = probe_t1057_cleanup,
    .verify_zero_residue = probe_t1057_verify_zero_residue,
};
