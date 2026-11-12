/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1574.004 - Dylib and Shared Object Library Path Hijacking Audit Probe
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

static int probe_t1574_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1574_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx,
        "T1574.004",
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs",
        NULL,
        NULL
    );
#else
    const char *dyld_val = getenv("DYLD_INSERT_LIBRARIES");
    const char *ld_lib_val = getenv("LD_LIBRARY_PATH");
    bool dyld_present = (dyld_val != NULL && dyld_val[0] != '\0');
    bool ld_lib_present = (ld_lib_val != NULL && ld_lib_val[0] != '\0');

    bool p1_exists = false, p1_blocked = false;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/usr/local/lib", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = false;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/ld.so.conf", &p2_exists, &p2_blocked);
    const char *verdict = rico_probe_boundary_verdict(st1, st2);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1574.004\",\"dyld_env_present\":%s,\"ld_library_path_set\":%s,\"path1_status\":\"%s\",\"path2_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             dyld_present ? "true" : "false",
             ld_lib_present ? "true" : "false",
             rico_probe_path_status_str(st1),
             rico_probe_path_status_str(st2),
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1574.004 dylib/linker boundary audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1574_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "dylib_hijack_audit", "t1574-004-dylib-audit", ctx->telemetry_json);
}

static int probe_t1574_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1574_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1574_004 = {
    .plugin_id           = "plugin-mitre-t1574-004-dylib-hijack",
    .name                = "Dylib and Shared Object Library Path Hijacking Audit Probe",
    .technique_id        = "T1574.004",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing /usr/local/lib write permissions and DYLD_INSERT_LIBRARIES environment sanitization",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1574_004_pre_check,
    .execute             = probe_t1574_004_execute,
    .gather_evidence     = probe_t1574_004_gather_evidence,
    .cleanup             = probe_t1574_004_cleanup,
    .verify_zero_residue = probe_t1574_004_verify_zero_residue,
};
