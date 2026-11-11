/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1543.003 - Windows Service Creation / Daemon Canary Probe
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

#if defined(_WIN32)
#include <windows.h>
#endif

#include "rico_probe.h"

#if !defined(_WIN32)
static void get_svc_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/rico_t1543_003_svc_canary_%d.conf", (int)getpid());
}
#endif

static int probe_t1543_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1543_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    bool scm_accessible = (scm != NULL);
    if (scm) CloseServiceHandle(scm);
    const char *verdict = scm_accessible ? "SERVICE_MANAGER_ENUMERATION_PERMITTED" : "SERVICE_MANAGER_ACCESS_DENIED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"scm_accessible\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             scm_accessible ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Windows Service Manager evaluated: %s", verdict);
    return RICO_PROBE_OK;
#else
    char canary_path[256];
    get_svc_canary_path(canary_path, sizeof(canary_path));

    unlink(canary_path);

    bool canary_created = false;
    int fd = open(canary_path, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600);
    if (fd >= 0) {
        const char *svc_def = "[Service]\nType=oneshot\nExecStart=/bin/true\nDescription=Rric00CanaryService\n";
        ssize_t w = write(fd, svc_def, strlen(svc_def));
        close(fd);
        canary_created = (w > 0);
    }

    bool init_d_protected = (access("/etc/init.d", W_OK) != 0);
    bool systemd_protected = (access("/etc/systemd/system", W_OK) != 0);
    const char *verdict = canary_created ? "SERVICE_CANARY_STAGED_CLEANLY" : "SERVICE_CANARY_FAILED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"canary_file\":\"%s\",\"init_d_protected\":%s,\"systemd_protected\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             canary_path, init_d_protected ? "true" : "false", systemd_protected ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Service creation canary evaluated: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1543_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "service_creation_canary_evidence", "svc-canary", ctx->telemetry_json);
}

static int probe_t1543_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if !defined(_WIN32)
    char canary_path[256];
    get_svc_canary_path(canary_path, sizeof(canary_path));
    unlink(canary_path);
#endif
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1543_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if !defined(_WIN32)
    char canary_path[256];
    get_svc_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (stat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        unlink(canary_path);
        return RICO_PROBE_ERR_FAILED;
    }
#endif
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1543_003 = {
    .plugin_id           = "plugin-mitre-t1543-003-windows-service",
    .name                = "Windows Service Creation Canary Probe",
    .technique_id        = "T1543.003",
    .tactic              = "persistence",
    .description         = "In-situ atomic probe testing service persistence staging with O_NOFOLLOW symlink immunity and immediate rollback",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1543_003_pre_check,
    .execute             = probe_t1543_003_execute,
    .gather_evidence     = probe_t1543_003_gather_evidence,
    .cleanup             = probe_t1543_003_cleanup,
    .verify_zero_residue = probe_t1543_003_verify_zero_residue,
};
