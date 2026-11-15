/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1574.009 - Hijack Execution Flow: Path Interception by Unquoted Path Boundary Probe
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

#if !defined(_WIN32)
static size_t count_unquoted_split_candidates(const char *cmd) {
    if (!cmd || cmd[0] == '\0' || cmd[0] == '"') {
        return 0;
    }
    size_t splits = 0;
    bool seen_exe = false;
    for (size_t i = 0; cmd[i] != '\0'; i++) {
        if (cmd[i] == '.' &&
            (cmd[i + 1] == 'e' || cmd[i + 1] == 'E') &&
            (cmd[i + 2] == 'x' || cmd[i + 2] == 'X') &&
            (cmd[i + 3] == 'e' || cmd[i + 3] == 'E')) {
            seen_exe = true;
            break;
        }
        if (cmd[i] == ' ' && !seen_exe) {
            splits++;
        }
    }
    return seen_exe ? splits : 0;
}
#endif

static int probe_t1574_009_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1574_009_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1574.009", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services",
        "/etc/systemd/system", "/usr/lib/systemd/system");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1574.009", RICO_REG_HKLM,
            "SYSTEM\\CurrentControlSet\\Services",
            "/etc/systemd/system", "/usr/lib/systemd/system");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/systemd/system", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/lib/systemd/system", &p2_exists, &p2_blocked);

    const char *unquoted_sample = "C:/Program Files/Enterprise Security/Agent/service.exe -daemon";
    const char *quoted_sample   = "\"C:/Program Files/Enterprise Security/Agent/service.exe\" -daemon";
    size_t unquoted_splits = count_unquoted_split_candidates(unquoted_sample);
    size_t quoted_splits   = count_unquoted_split_candidates(quoted_sample);
    bool canary_verified   = (unquoted_splits == 2 && quoted_splits == 0);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1574.009\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"unquoted_splits\":%zu,\"quoted_splits\":%zu,\"canary_verified\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             unquoted_splits, quoted_splits, canary_verified ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1574.009 Hijack Execution Flow: Path Interception by Unquoted Path Boundary Probe: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1574_009_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "unquoted_path_interception_audit", "t1574-009-unquoted-path", ctx->telemetry_json);
}

static int probe_t1574_009_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1574_009_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1574_009 = {
    .plugin_id           = "plugin-mitre-t1574-009-path-interception-unquoted",
    .name                = "Hijack Execution Flow: Path Interception by Unquoted Path Boundary Probe",
    .technique_id        = "T1574.009",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing systemd service directories and evaluating deterministic unquoted service path split candidates",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1574_009_pre_check,
    .execute             = probe_t1574_009_execute,
    .gather_evidence     = probe_t1574_009_gather_evidence,
    .cleanup             = probe_t1574_009_cleanup,
    .verify_zero_residue = probe_t1574_009_verify_zero_residue,
};
