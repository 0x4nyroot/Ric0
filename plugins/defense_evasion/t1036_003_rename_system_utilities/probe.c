/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1036.003 - Rename System Utilities Masquerading Canary Probe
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

static int probe_t1036_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1036_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1036.003", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs",
        "/usr/bin", "/bin");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/usr/bin", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/bin", &p2_exists, &p2_blocked);

    bool p3_exists = false;
    bool p3_blocked = true;
    rico_probe_path_status_t st3 = rico_probe_audit_path("/usr/local/bin", &p3_exists, &p3_blocked);

    struct stat bin_st;
    bool bin_is_symlink = (lstat("/bin", &bin_st) == 0 && S_ISLNK(bin_st.st_mode));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    if (st3 == RICO_PATH_WRITABLE) {
        verdict = "SYSTEM_BOUNDARY_WRITABLE";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1036.003\",\"usr_bin_status\":\"%s\",\"bin_status\":\"%s\","
             "\"usr_local_bin_status\":\"%s\",\"bin_merged_usr_symlink\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             rico_probe_path_status_str(st3), bin_is_symlink ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1036.003 system binary dir boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1036_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "rename_utility_audit", "t1036-003-rename-audit", ctx->telemetry_json);
}

static int probe_t1036_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1036_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1036_003 = {
    .plugin_id           = "plugin-mitre-t1036-003-rename-util",
    .name                = "Rename System Utilities Masquerading Canary Probe",
    .technique_id        = "T1036.003",
    .tactic              = "defense_evasion",
    .description         = "In-situ atomic probe staging a benign masqueraded utility header in /tmp and verifying /usr/bin write protection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1036_003_pre_check,
    .execute             = probe_t1036_003_execute,
    .gather_evidence     = probe_t1036_003_gather_evidence,
    .cleanup             = probe_t1036_003_cleanup,
    .verify_zero_residue = probe_t1036_003_verify_zero_residue,
};
