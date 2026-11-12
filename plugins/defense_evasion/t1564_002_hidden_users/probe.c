/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1564.002 - Hidden Users Display Manager and Registry Audit Probe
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

static int probe_t1564_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1564_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    HKEY hkey = NULL;
    LONG res = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts\\UserList", 0, KEY_WRITE, &hkey);
    bool write_blocked = (res != ERROR_SUCCESS);
    if (!write_blocked && hkey) RegCloseKey(hkey);
    const char *verdict = write_blocked ? "WIN32_DACL_WRITE_BLOCKED" : "WIN32_DACL_WRITABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1564.002\",\"dacl_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             write_blocked ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1564.002 Windows DACL audit completed: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool path1_exists = (access("/var/lib/AccountsService/users", F_OK) == 0);
    bool path1_write_blocked = (access("/var/lib/AccountsService/users", W_OK) != 0);
    bool path2_write_blocked = (access("/etc/lightdm/users.conf", W_OK) != 0);
    const char *verdict = (path1_write_blocked && path2_write_blocked) ? "SYSTEM_BOUNDARY_PROTECTED" : "SYSTEM_BOUNDARY_WRITABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1564.002\",\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             path1_exists ? "true" : "false",
             path1_write_blocked ? "true" : "false",
             path2_write_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1564.002 validation probe completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1564_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "hidden_users_audit", "t1564-002-hiddenuser-audit", ctx->telemetry_json);
}

static int probe_t1564_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1564_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1564_002 = {
    .plugin_id           = "plugin-mitre-t1564-002-hidden-users",
    .name                = "Hidden Users Display Manager and Registry Audit Probe",
    .technique_id        = "T1564.002",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing Windows Winlogon SpecialAccounts UserList and Linux AccountsService/LightDM hidden user configs",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1564_002_pre_check,
    .execute             = probe_t1564_002_execute,
    .gather_evidence     = probe_t1564_002_gather_evidence,
    .cleanup             = probe_t1564_002_cleanup,
    .verify_zero_residue = probe_t1564_002_verify_zero_residue,
};
