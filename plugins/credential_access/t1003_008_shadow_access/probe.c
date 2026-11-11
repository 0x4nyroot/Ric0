/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1003.008 - Linux /etc/shadow Unprivileged Access Restriction Audit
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

static int probe_t1003_008_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1003_008_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    HKEY hkey = NULL;
    LONG res = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SAM\\SAM", 0, KEY_READ, &hkey);
    bool access_denied = (res == ERROR_ACCESS_DENIED);
    if (res == ERROR_SUCCESS) RegCloseKey(hkey);
    const char *verdict = access_denied ? "SHADOW_ACCESS_RESTRICTED" : "CRITICAL_CREDENTIAL_HIVE_READABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"sam_access_denied\":%s,\"win32_err\":%ld,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             access_denied ? "true" : "false", (long)res, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Windows SAM hive access restriction evaluated: %s", verdict);
    return RICO_PROBE_OK;
#else
    /* Active behavioral canary: Attempt direct unprivileged open() to trigger kernel auditd watch */
    int fd = open("/etc/shadow", O_RDONLY | O_NOFOLLOW);
    bool read_denied = false;
    int err_code = 0;
    if (fd < 0) {
        err_code = errno;
        read_denied = (err_code == EACCES || err_code == EPERM);
    } else {
        /* Strictly zero leak: immediately close descriptor without extracting hashes */
        close(fd);
        read_denied = false;
    }

    struct stat st;
    unsigned int shadow_mode = 0;
    bool world_readable = false;
    if (stat("/etc/shadow", &st) == 0) {
        shadow_mode = (unsigned int)(st.st_mode & 0777);
        world_readable = ((st.st_mode & S_IROTH) != 0);
    }
    const char *verdict = (read_denied && !world_readable) ? "SHADOW_ACCESS_RESTRICTED" : "CRITICAL_SHADOW_WORLD_READABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"shadow_mode_octal\":\"%04o\",\"world_readable\":%s,\"open_denied\":%s,\"errno\":%d,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             shadow_mode, world_readable ? "true" : "false", read_denied ? "true" : "false", err_code, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Linux /etc/shadow privilege audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1003_008_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "shadow_permission_audit", "etc-shadow-acl", ctx->telemetry_json);
}

static int probe_t1003_008_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1003_008_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1003_008 = {
    .plugin_id           = "plugin-mitre-t1003-008-shadow-audit",
    .name                = "Linux /etc/shadow Unprivileged Access Restriction Audit",
    .technique_id        = "T1003.008",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe verifying /etc/shadow permissions and unprivileged read denial without extracting hashes",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1003_008_pre_check,
    .execute             = probe_t1003_008_execute,
    .gather_evidence     = probe_t1003_008_gather_evidence,
    .cleanup             = probe_t1003_008_cleanup,
    .verify_zero_residue = probe_t1003_008_verify_zero_residue,
};
