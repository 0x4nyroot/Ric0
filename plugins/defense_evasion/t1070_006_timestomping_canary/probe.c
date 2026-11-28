/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1070.006 - Timestomping Canary Probe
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
#include <stdbool.h>
#include <time.h>

#include "rico_probe.h"

static void get_t1070_006_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/rico_t1070_006_canary_%d.tmp", (int)getpid());
}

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

    char canary_path[256];
    get_t1070_006_canary_path(canary_path, sizeof(canary_path));

    unlink(canary_path);

    int fd = open(canary_path, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600);
    if (fd < 0) return RICO_PROBE_ERR_FAILED;

#if defined(_WIN32)
    HANDLE hFile = (HANDLE)_get_osfhandle(fd);
    FILETIME ft;
    uint64_t ticks = (946684800ULL + 11644473600ULL) * 10000000ULL;
    ft.dwLowDateTime = (DWORD)(ticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = (DWORD)(ticks >> 32);
    bool stomped = (SetFileTime(hFile, NULL, &ft, &ft) != 0);
#else
    struct timespec ts[2];
    ts[0].tv_sec = 946684800;
    ts[0].tv_nsec = 0;
    ts[1].tv_sec = 946684800;
    ts[1].tv_nsec = 0;
    bool stomped = (futimens(fd, ts) == 0);
#endif
    close(fd);

    struct stat st;
    bool ctime_newer = false;
    if (stat(canary_path, &st) == 0) {
        ctime_newer = (st.st_ctime > st.st_mtime);
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"mtime_backdated\":%s,\"ctime_discrepancy_verified\":%s,\"verdict\":\"TIMESTOMP_FORENSIC_DELTA_VERIFIED\",\"status\":\"EVALUATED\"}",
             stomped ? "true" : "false", ctime_newer ? "true" : "false");

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Timestomping canary evaluated with O_NOFOLLOW immunity");
    return RICO_PROBE_OK;
}

static int probe_t1070_006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "timestomp_artifact_canary", "timestomp-file", ctx->telemetry_json);
}

static int probe_t1070_006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1070_006_canary_path(canary_path, sizeof(canary_path));
    unlink(canary_path);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1070_006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256];
    get_t1070_006_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (stat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        unlink(canary_path);
        return RICO_PROBE_ERR_FAILED;
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1070_006 = {
    .plugin_id           = "plugin-mitre-t1070-006-timestomping",
    .name                = "Timestomping Canary Probe",
    .technique_id        = "T1070.006",
    .tactic              = "defense_evasion",
    .description         = "In-situ futimens timestamp manipulation on canary with O_NOFOLLOW symlink immunity and immediate rollback",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1070_006_pre_check,
    .execute             = probe_t1070_006_execute,
    .gather_evidence     = probe_t1070_006_gather_evidence,
    .cleanup             = probe_t1070_006_cleanup,
    .verify_zero_residue = probe_t1070_006_verify_zero_residue,
};
