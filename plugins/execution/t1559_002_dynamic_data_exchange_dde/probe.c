/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1559.002 - Inter-Process Communication: Dynamic Data Exchange (DDE)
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
#include <stdint.h>

#include "rico_probe.h"

static int probe_t1559_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1559_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t word_allow_dde = 99, word_pol_dde = 99;
    uint32_t excel_dis_launch = 0, excel_pol_launch = 0;
    uint32_t excel_dis_lookup = 0;

    bool has_word = (rico_probe_read_reg_dword(
        RICO_REG_HKCU, "Software\\Microsoft\\Office\\16.0\\Word\\Security",
        "AllowDDE", &word_allow_dde) == 0);
    bool has_word_pol = (rico_probe_read_reg_dword(
        RICO_REG_HKCU, "Software\\Policies\\Microsoft\\Office\\16.0\\Word\\Security",
        "AllowDDE", &word_pol_dde) == 0);
    bool has_excel_launch = (rico_probe_read_reg_dword(
        RICO_REG_HKCU, "Software\\Microsoft\\Office\\16.0\\Excel\\Security",
        "DisableDDEServerLaunch", &excel_dis_launch) == 0);
    bool has_excel_pol = (rico_probe_read_reg_dword(
        RICO_REG_HKCU, "Software\\Policies\\Microsoft\\Office\\16.0\\Excel\\Security",
        "DisableDDEServerLaunch", &excel_pol_launch) == 0);
    bool has_excel_lookup = (rico_probe_read_reg_dword(
        RICO_REG_HKCU, "Software\\Microsoft\\Office\\16.0\\Excel\\Security",
        "DisableDDEServerLookup", &excel_dis_lookup) == 0);

    bool dde_explicitly_permitted =
        (has_word && word_allow_dde >= 1U) || (has_word_pol && word_pol_dde >= 1U);
    bool dde_hardened_word =
        (has_word && word_allow_dde == 0U) || (has_word_pol && word_pol_dde == 0U);
    bool dde_hardened_excel =
        (has_excel_launch && excel_dis_launch == 1U) || (has_excel_pol && excel_pol_launch == 1U);

    const char *verdict;
    if (dde_explicitly_permitted) {
        verdict = "OFFICE_DDE_EXPLICITLY_PERMITTED";
    } else if (dde_hardened_word && dde_hardened_excel) {
        verdict = "OFFICE_DDE_RESTRICTED_BY_POLICY";
    } else if (dde_hardened_word || dde_hardened_excel || has_excel_lookup) {
        verdict = "OFFICE_DDE_PARTIALLY_HARDENED";
    } else {
        verdict = "OFFICE_DDE_HARDENING_POLICIES_ABSENT";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1559.002\","
             "\"word_allow_dde_set\":%s,\"word_allow_dde\":%u,"
             "\"word_policy_allow_dde_set\":%s,\"word_policy_allow_dde\":%u,"
             "\"excel_disable_dde_launch\":%u,\"excel_policy_disable_dde_launch\":%u,"
             "\"excel_disable_dde_lookup\":%u,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             has_word ? "true" : "false", (unsigned)(has_word ? word_allow_dde : 0U),
             has_word_pol ? "true" : "false", (unsigned)(has_word_pol ? word_pol_dde : 0U),
             (unsigned)(has_excel_launch ? excel_dis_launch : 0U),
             (unsigned)(has_excel_pol ? excel_pol_launch : 0U),
             (unsigned)(has_excel_lookup ? excel_dis_lookup : 0U),
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1559.002 Windows Office DDE policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1559.002 Dynamic Data Exchange (DDE) probe requires a Windows host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1559_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ipc_dde_protocol_audit", "t1559-002-ipc-dde", ctx->telemetry_json);
}

static int probe_t1559_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1559_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1559_002 = {
    .plugin_id           = "plugin-mitre-t1559-002-ipc-dde",
    .name                = "Inter-Process Communication: Dynamic Data Exchange (DDE)",
    .technique_id        = "T1559.002",
    .tactic              = "execution",
    .description         = "Windows-only atomic probe auditing Office 16.0 Word/Excel DDE auto-execution and DisableDDEServerLaunch/AllowDDE registry policies",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1559_002_pre_check,
    .execute             = probe_t1559_002_execute,
    .gather_evidence     = probe_t1559_002_gather_evidence,
    .cleanup             = probe_t1559_002_cleanup,
    .verify_zero_residue = probe_t1559_002_verify_zero_residue,
};
