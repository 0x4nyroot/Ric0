/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1547.008 - Boot or Logon Autostart Execution: Windows LSASS Driver SSP/LSA Package Audit Probe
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

static int probe_t1547_008_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s (Windows-only)", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1547_008_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t run_as_ppl = 0;
    bool ppl_ok = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "RunAsPPL", &run_as_ppl) == RICO_PROBE_OK);
    char sec_pkgs[256] = {0};
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "Security Packages", sec_pkgs, sizeof(sec_pkgs));
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa");
    const char *verdict = (reg_st == RICO_PATH_WRITABLE)
        ? "LSA_REG_KEY_WRITABLE_INJECTION_RISK"
        : ((!ppl_ok || run_as_ppl == 0) ? "LSA_PPL_NOT_ENFORCED" : "LSASS_SSP_PROTECTION_HARDENED");
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1547.008\","
             "\"run_as_ppl_configured\":%s,\"run_as_ppl\":%u,"
             "\"security_packages\":\"%s\",\"reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             ppl_ok ? "true" : "false", (unsigned int)run_as_ppl,
             sec_pkgs, rico_probe_path_status_str(reg_st), verdict);
    rico_probe_secure_zero(sec_pkgs, sizeof(sec_pkgs));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1547.008 Windows LSASS/RunAsPPL audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message), "T1547.008 targets Windows LSASS Security Support Providers");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1547_008_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "lsass_driver_injection_audit", "t1547-008-lsass-driver", ctx->telemetry_json);
}

static int probe_t1547_008_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1547_008_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1547_008 = {
    .plugin_id           = "plugin-mitre-t1547-008-lsass-driver",
    .name                = "Boot or Logon Autostart Execution: LSASS Driver Audit Probe",
    .technique_id        = "T1547.008",
    .tactic              = "persistence",
    .description         = "Windows-specific atomic probe auditing HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa RunAsPPL, Security Packages, and registry DAC ACLs",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1547_008_pre_check,
    .execute             = probe_t1547_008_execute,
    .gather_evidence     = probe_t1547_008_gather_evidence,
    .cleanup             = probe_t1547_008_cleanup,
    .verify_zero_residue = probe_t1547_008_verify_zero_residue,
};
