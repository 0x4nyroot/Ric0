/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1574.001 - DLL and Shared Library Search Order Hijacking Audit Probe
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

static int probe_t1574_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1574_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *sm_key = "SYSTEM\\CurrentControlSet\\Control\\Session Manager";
    rico_probe_path_status_t st = rico_probe_audit_reg_write(RICO_REG_HKLM, sm_key);
    uint32_t safe_dll = 1;
    bool has_sd = (rico_probe_read_reg_dword(RICO_REG_HKLM, sm_key, "SafeDllSearchMode", &safe_dll) == RICO_PROBE_OK);
    const char *verdict = rico_probe_reg_verdict(st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1574.001\",\"reg_status\":\"%s\",\"dacl_write_blocked\":%s,\"safe_dll_search_mode\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st),
             (st == RICO_PATH_WRITE_BLOCKED) ? "true" : "false",
             has_sd ? safe_dll : 1u,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1574.001 Windows DLL search order audit completed: %s", verdict);
    return RICO_PROBE_OK;
#else
    return rico_probe_exec_boundary_audit(
        ctx,
        "T1574.001",
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager",
        "/lib",
        "/usr/lib"
    );
#endif
}

static int probe_t1574_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "dll_search_order_audit", "t1574-001-dllsearch-audit", ctx->telemetry_json);
}

static int probe_t1574_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1574_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1574_001 = {
    .plugin_id           = "plugin-mitre-t1574-001-dll-search-order",
    .name                = "DLL and Shared Library Search Order Hijacking Audit Probe",
    .technique_id        = "T1574.001",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing Windows SafeDllSearchMode and Linux /lib and /usr/lib directory write protection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1574_001_pre_check,
    .execute             = probe_t1574_001_execute,
    .gather_evidence     = probe_t1574_001_gather_evidence,
    .cleanup             = probe_t1574_001_cleanup,
    .verify_zero_residue = probe_t1574_001_verify_zero_residue,
};
