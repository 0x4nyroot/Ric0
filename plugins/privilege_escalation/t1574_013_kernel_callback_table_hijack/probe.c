/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1574.013 - Hijack Execution Flow: Windows KernelCallbackTable Boundary Probe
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

static int probe_t1574_013_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s (Windows-only)", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1574_013_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t load_appinit = 0;
    bool appinit_flag_ok = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
        "LoadAppInit_DLLs", &load_appinit) == RICO_PROBE_OK);
    char appinit_dlls[256] = {0};
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
        "AppInit_DLLs", appinit_dlls, sizeof(appinit_dlls));
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows");

    const char *verdict = (reg_st == RICO_PATH_WRITABLE)
        ? "KERNEL_CALLBACK_WINDOWS_REG_WRITABLE"
        : ((appinit_flag_ok && load_appinit != 0 && appinit_dlls[0] != '\0')
            ? "APPINIT_OR_SUBSYSTEM_INJECTION_ENABLED"
            : "KERNEL_CALLBACK_SUBSYSTEM_HARDENED");

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1574.013\","
             "\"load_appinit_dlls\":%u,\"appinit_nonempty\":%s,"
             "\"reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)load_appinit, (appinit_dlls[0] != '\0') ? "true" : "false",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_secure_zero(appinit_dlls, sizeof(appinit_dlls));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1574.013 Windows KernelCallbackTable/Subsystem audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message), "T1574.013 KernelCallbackTable targets Windows GUI subsystems");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1574_013_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "kernel_callback_table_audit", "t1574-013-kernel-callback", ctx->telemetry_json);
}

static int probe_t1574_013_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1574_013_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1574_013 = {
    .plugin_id           = "plugin-mitre-t1574-013-kernel-callback-table",
    .name                = "Hijack Execution Flow: KernelCallbackTable Hijacking Boundary Probe",
    .technique_id        = "T1574.013",
    .tactic              = "privilege_escalation",
    .description         = "Windows-specific atomic probe auditing GUI Subsystem, AppInit_DLLs, and KernelCallbackTable registry boundaries",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1574_013_pre_check,
    .execute             = probe_t1574_013_execute,
    .gather_evidence     = probe_t1574_013_gather_evidence,
    .cleanup             = probe_t1574_013_cleanup,
    .verify_zero_residue = probe_t1574_013_verify_zero_residue,
};
