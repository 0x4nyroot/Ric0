/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1003.002 - Security Account Manager (SAM) Database Lock Audit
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

static int probe_t1003_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1003_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    HKEY hkey = NULL;
    LONG res = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SAM\\SAM\\Domains\\Account", 0, KEY_READ, &hkey);
    bool access_blocked = (res == ERROR_ACCESS_DENIED);
    if (res == ERROR_SUCCESS) RegCloseKey(hkey);
    const char *verdict = access_blocked ? "CREDENTIAL_HIVE_LOCKED" : "CREDENTIAL_ARCHIVE_READABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"sam_domains_blocked\":%s,\"win32_err\":%ld,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             access_blocked ? "true" : "false", (long)res, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "SAM registry hive security boundary evaluated: %s", verdict);
    return RICO_PROBE_OK;
#else
    int fd_samba = open("/var/lib/samba/private/passdb.tdb", O_RDONLY | O_NOFOLLOW);
    bool samba_blocked = (fd_samba < 0);
    if (fd_samba >= 0) close(fd_samba);

    int fd_opasswd = open("/etc/security/opasswd", O_RDONLY | O_NOFOLLOW);
    bool opasswd_blocked = (fd_opasswd < 0);
    if (fd_opasswd >= 0) close(fd_opasswd);

    const char *verdict = (samba_blocked && opasswd_blocked) ? "CREDENTIAL_HIVE_LOCKED" : "CREDENTIAL_ARCHIVE_READABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"samba_passdb_blocked\":%s,\"opasswd_blocked\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             samba_blocked ? "true" : "false", opasswd_blocked ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "SAM and credential hive access audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1003_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "sam_database_lock_audit", "sam-passdb-lock", ctx->telemetry_json);
}

static int probe_t1003_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1003_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1003_002 = {
    .plugin_id           = "plugin-mitre-t1003-002-sam-lock-audit",
    .name                = "Security Account Manager (SAM) Database Lock Audit",
    .technique_id        = "T1003.002",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing local SAM/passdb credential database lock and unprivileged access denial",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1003_002_pre_check,
    .execute             = probe_t1003_002_execute,
    .gather_evidence     = probe_t1003_002_gather_evidence,
    .cleanup             = probe_t1003_002_cleanup,
    .verify_zero_residue = probe_t1003_002_verify_zero_residue,
};
