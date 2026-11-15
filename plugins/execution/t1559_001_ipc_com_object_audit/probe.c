/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1559.001 - Inter-Process Communication: Component Object Model (COM)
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

static int probe_t1559_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1559_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char raw_enable_dcom[32] = {0}, raw_remote[32] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Ole",
                                  "EnableDCOM", raw_enable_dcom, sizeof(raw_enable_dcom));
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Ole",
                                  "EnableRemoteConnect", raw_remote, sizeof(raw_remote));

    uint32_t auth_level = 0, imp_level = 0;
    bool has_auth = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Ole",
        "LegacyAuthenticationLevel", &auth_level) == 0);
    bool has_imp = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Ole",
        "LegacyImpersonationLevel", &imp_level) == 0);

    rico_probe_path_status_t hklm_ole = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Ole");
    rico_probe_path_status_t hkcu_clsid = rico_probe_audit_reg_write(
        RICO_REG_HKCU, "Software\\Classes\\CLSID");

    bool dcom_enabled = (raw_enable_dcom[0] == 'Y' || raw_enable_dcom[0] == 'y');
    const char *verdict;
    if (hklm_ole == RICO_PATH_WRITABLE) {
        verdict = "HKLM_OLE_COM_REGISTRY_WRITABLE";
    } else if (dcom_enabled && has_auth && auth_level < 5U) {
        verdict = "DCOM_ENABLED_WITH_LOW_AUTH_LEVEL";
    } else if (!dcom_enabled && raw_enable_dcom[0] != '\0') {
        verdict = "COM_DCOM_DISABLED_OR_HARDENED";
    } else if (hkcu_clsid == RICO_PATH_WRITABLE) {
        verdict = "COM_HKCU_CLSID_TREATAS_SURFACE_OPEN";
    } else {
        verdict = "COM_OLE_REGISTRY_HARDENED";
    }

    char safe_dcom[32], safe_remote[32];
    rico_probe_sanitize_json_ascii(raw_enable_dcom, safe_dcom, sizeof(safe_dcom));
    rico_probe_sanitize_json_ascii(raw_remote, safe_remote, sizeof(safe_remote));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1559.001\","
             "\"enable_dcom\":\"%s\",\"enable_remote_connect\":\"%s\","
             "\"legacy_auth_level\":%u,\"legacy_impersonation_level\":%u,"
             "\"hklm_ole_reg_status\":\"%s\",\"hkcu_clsid_reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_dcom, safe_remote,
             (unsigned)(has_auth ? auth_level : 0U),
             (unsigned)(has_imp ? imp_level : 0U),
             rico_probe_path_status_str(hklm_ole),
             rico_probe_path_status_str(hkcu_clsid),
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1559.001 Windows COM/DCOM registry audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1559.001 Component Object Model (COM) probe requires a Windows host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1559_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ipc_com_dbus_audit", "t1559-001-ipc-com", ctx->telemetry_json);
}

static int probe_t1559_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1559_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1559_001 = {
    .plugin_id           = "plugin-mitre-t1559-001-ipc-com",
    .name                = "Inter-Process Communication: Component Object Model",
    .technique_id        = "T1559.001",
    .tactic              = "execution",
    .description         = "Windows-only atomic probe auditing HKLM\\SOFTWARE\\Microsoft\\Ole DCOM settings, authentication/impersonation levels, and HKCU CLSID activation ACLs",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1559_001_pre_check,
    .execute             = probe_t1559_001_execute,
    .gather_evidence     = probe_t1559_001_gather_evidence,
    .cleanup             = probe_t1559_001_cleanup,
    .verify_zero_residue = probe_t1559_001_verify_zero_residue,
};
