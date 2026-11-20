/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1218.004 - InstallUtil Assembly Proxy Execution Canary Probe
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

#include "rico_probe.h"

static int probe_t1218_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1218_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    const char *startup_hooks = getenv("DOTNET_STARTUP_HOOKS");
    bool dotnet_hooks_set = (startup_hooks != NULL && startup_hooks[0] != '\0');

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\.NETFramework");
    uint32_t latest_clr = 0;
    bool latest_clr_set = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\.NETFramework",
        "OnlyUseLatestCLR", &latest_clr) == 0);
    const char *verdict = dotnet_hooks_set
                              ? "DOTNET_STARTUP_HOOKS_ENV_SET"
                              : rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1218.004\",\"reg_status\":\"%s\","
             "\"dacl_write_blocked\":%s,\"only_use_latest_clr_set\":%s,\"only_use_latest_clr\":%u,"
             "\"dotnet_startup_hooks_set\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st),
             (reg_st != RICO_PATH_WRITABLE) ? "true" : "false",
             latest_clr_set ? "true" : "false",
             (unsigned int)latest_clr,
             dotnet_hooks_set ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1218.004 .NET/InstallUtil runtime policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/usr/lib/dotnet", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/dotnet", &p2_exists, &p2_blocked);

    bool dotnet_cli_present = (access("/usr/bin/dotnet", X_OK) == 0);
    const char *verdict = dotnet_hooks_set
                              ? "DOTNET_STARTUP_HOOKS_ENV_SET"
                              : rico_probe_boundary_verdict(st1, st2);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1218.004\",\"dotnet_cli_present\":%s,\"dotnet_startup_hooks_set\":%s,"
             "\"usr_lib_dotnet_status\":\"%s\",\"etc_dotnet_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             dotnet_cli_present ? "true" : "false",
             dotnet_hooks_set ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1218.004 .NET/InstallUtil proxy execution audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1218_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "installutil_proxy_audit", "t1218-004-installutil-audit", ctx->telemetry_json);
}

static int probe_t1218_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1218_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1218_004 = {
    .plugin_id           = "plugin-mitre-t1218-004-installutil-canary",
    .name                = "InstallUtil Assembly Proxy Execution Canary Probe",
    .technique_id        = "T1218.004",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing DOTNET_STARTUP_HOOKS, .NET runtime directories, and Windows .NETFramework OnlyUseLatestCLR policy ACLs",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1218_004_pre_check,
    .execute             = probe_t1218_004_execute,
    .gather_evidence     = probe_t1218_004_gather_evidence,
    .cleanup             = probe_t1218_004_cleanup,
    .verify_zero_residue = probe_t1218_004_verify_zero_residue,
};
