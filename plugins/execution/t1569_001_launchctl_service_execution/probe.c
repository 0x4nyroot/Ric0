/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1569.001 - System Services: Launchctl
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
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1569_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1569_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(__APPLE__)
    bool lctl_exists = false, lctl_blocked = true;
    rico_probe_path_status_t st_lctl = rico_probe_audit_path("/bin/launchctl", &lctl_exists, &lctl_blocked);

    bool sysd_exists = false, sysd_blocked = true;
    rico_probe_path_status_t st_sysd = rico_probe_audit_path("/Library/LaunchDaemons", &sysd_exists, &sysd_blocked);

    int sys_files = 0, sys_writable = 0;
    bool run_at_load = false;
    char first_plist[192] = {0};
    (void)rico_probe_scan_dir_directive(
        "/Library/LaunchDaemons", "ProgramArguments",
        &sys_files, &sys_writable, &run_at_load, first_plist, sizeof(first_plist));

    char user_agents[512] = {0};
    const char *home = getenv("HOME");
    bool user_agents_writable = false;
    int user_files = 0, user_writable = 0;
    if (home && home[0]) {
        snprintf(user_agents, sizeof(user_agents), "%.460s/Library/LaunchAgents", home);
        bool ua_ex = false, ua_blk = true;
        (void)rico_probe_audit_path(user_agents, &ua_ex, &ua_blk);
        user_agents_writable = (ua_ex && !ua_blk);
        bool tmp = false;
        (void)rico_probe_scan_dir_directive(
            user_agents, "ProgramArguments",
            &user_files, &user_writable, &tmp, NULL, 0);
    }

    const char *verdict;
    if ((lctl_exists && !lctl_blocked) || (sysd_exists && !sysd_blocked) || sys_writable > 0) {
        verdict = "LAUNCHCTL_OR_SYSTEM_DAEMONS_WRITABLE";
    } else if (user_agents_writable || user_writable > 0) {
        verdict = "USER_LAUNCH_AGENTS_WRITABLE_SURFACE";
    } else {
        verdict = "LAUNCHCTL_SERVICE_BOUNDARIES_HARDENED";
    }

    char safe_match[192];
    rico_probe_sanitize_json_ascii(first_plist, safe_match, sizeof(safe_match));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"macos\",\"technique_id\":\"T1569.001\","
             "\"launchctl_status\":\"%s\",\"library_launchdaemons_status\":\"%s\","
             "\"system_daemons_scanned\":%d,\"system_daemons_writable\":%d,"
             "\"user_agents_scanned\":%d,\"user_agents_writable\":%d,"
             "\"program_arguments_present\":%s,\"first_daemon_plist\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st_lctl), rico_probe_path_status_str(st_sysd),
             sys_files, sys_writable, user_files, user_writable,
             run_at_load ? "true" : "false", safe_match, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1569.001 macOS launchctl boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1569.001 macOS launchctl service execution probe requires a macOS host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1569_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "launchctl_service_execution_audit", "t1569-001-launchctl", ctx->telemetry_json);
}

static int probe_t1569_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1569_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1569_001 = {
    .plugin_id           = "plugin-mitre-t1569-001-launchctl-execution",
    .name                = "System Services: Launchctl",
    .technique_id        = "T1569.001",
    .tactic              = "execution",
    .description         = "macOS-only atomic probe auditing /bin/launchctl and LaunchDaemons/LaunchAgents plist ACL boundaries against unauthorized service execution",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1569_001_pre_check,
    .execute             = probe_t1569_001_execute,
    .gather_evidence     = probe_t1569_001_gather_evidence,
    .cleanup             = probe_t1569_001_cleanup,
    .verify_zero_residue = probe_t1569_001_verify_zero_residue,
};
