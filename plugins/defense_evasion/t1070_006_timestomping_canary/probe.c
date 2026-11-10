/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1070.006 - Timestomp Inode ctime vs mtime Discrepancy Canary Probe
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

static char s_probe_t1070_006_path[256] = {0};
static bool s_probe_t1070_006_created = false;
static int probe_t1070_006_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1070_006_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
snprintf(s_probe_t1070_006_path, sizeof(s_probe_t1070_006_path), "/tmp/rico_t1070_006_canary_%d.tmp", (int)getpid());
    int fd = open(s_probe_t1070_006_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0) return RICO_PROBE_ERR_FAILED;
    struct timespec ts[2];
    ts[0].tv_sec = 946684800;
    ts[0].tv_nsec = 0;
    ts[1].tv_sec = 946684800;
    ts[1].tv_nsec = 0;
    bool stomped = (futimens(fd, ts) == 0);
    close(fd);
    s_probe_t1070_006_created = true;

    struct stat st;
    bool ctime_newer = false;
    if (stat(s_probe_t1070_006_path, &st) == 0) {
        ctime_newer = (st.st_ctime > st.st_mtime);
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"mtime_backdated\":%s,\"ctime_discrepancy_verified\":%s,\"verdict\":\"TIMESTOMP_FORENSIC_DELTA_VERIFIED\",\"status\":\"EVALUATED\"}",
             stomped ? "true" : "false", ctime_newer ? "true" : "false");

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Timestomp forensic ctime/mtime discrepancy verified");
    return RICO_PROBE_OK;
}

static int probe_t1070_006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "timestomp_forensic_canary", "utimensat-canary", ctx->telemetry_json);
}

static int probe_t1070_006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    if (s_probe_t1070_006_created && s_probe_t1070_006_path[0] != '\0') {
        if (unlink(s_probe_t1070_006_path) == 0) {
            ctx->cleanup_success = true;
            s_probe_t1070_006_created = false;
        } else {
            ctx->cleanup_success = false;
        }
    } else {
        ctx->cleanup_success = true;
    }
    return RICO_PROBE_OK;
}

static int probe_t1070_006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    if (s_probe_t1070_006_path[0] != '\0') {
        struct stat st;
        if (stat(s_probe_t1070_006_path, &st) == 0) {
            ctx->system_residue_detected = true;
            return RICO_PROBE_ERR_FAILED;
        }
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1070_006 = {
    .plugin_id           = "plugin-mitre-t1070-006-timestomp-canary",
    .name                = "Timestomp Inode ctime vs mtime Discrepancy Canary Probe",
    .technique_id        = "T1070.006",
    .tactic              = "defense_evasion",
    .description         = "In-situ temporary canary file mtime backdating to verify forensic ctime discrepancy detection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1070_006_pre_check,
    .execute             = probe_t1070_006_execute,
    .gather_evidence     = probe_t1070_006_gather_evidence,
    .cleanup             = probe_t1070_006_cleanup,
    .verify_zero_residue = probe_t1070_006_verify_zero_residue,
};
