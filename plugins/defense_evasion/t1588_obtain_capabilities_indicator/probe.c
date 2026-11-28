/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1588 - Obtain Capabilities: Package Repository Trust & Fetch Tool Surface Audit Probe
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

static int probe_t1588_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1588_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *win_fetchers[] = { "curl.exe", "certutil.exe", "bitsadmin.exe", "winget.exe" };
    char found[256] = {0};
    bool fetcher_ok = (rico_probe_check_bin_in_path(win_fetchers, 4, found, sizeof(found)) == RICO_PROBE_OK);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Client");
    const char *verdict = (reg_st == RICO_PATH_WRITABLE)
        ? "FETCH_POLICY_REG_WRITABLE"
        : (fetcher_ok ? "TRANSFER_TOOLING_PRESENT" : "TRANSFER_TOOLING_ABSENT");
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1588\","
             "\"fetcher_present\":%s,\"found_tool\":\"%s\",\"reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             fetcher_ok ? "true" : "false", found,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1588 Windows obtain capabilities audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/apt/trusted.gpg.d", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/apt/sources.list", &p2_exists, &p2_blocked);

    const char *fetchers[] = { "curl", "wget", "git", "pip3", "npm" };
    char found_fetcher[256] = {0};
    bool fetcher_present = (rico_probe_check_bin_in_path(fetchers, 5, found_fetcher, sizeof(found_fetcher)) == RICO_PROBE_OK);

    int trusted_gpg_files = 0, trusted_gpg_writable = 0;
    (void)rico_probe_scan_dir_directive("/etc/apt/trusted.gpg.d", NULL, &trusted_gpg_files, &trusted_gpg_writable, NULL, NULL, 0);

    int sources_d_files = 0, sources_d_writable = 0;
    bool insecure_http_repo = false;
    (void)rico_probe_scan_dir_directive("/etc/apt/sources.list.d", "http://", &sources_d_files, &sources_d_writable, &insecure_http_repo, NULL, 0);

    const char *insecure_toks[] = { "http://", "trusted=yes" };
    bool main_sources_insecure = false;
    (void)rico_probe_scan_file_tokens("/etc/apt/sources.list", insecure_toks, 2, &main_sources_insecure, NULL, NULL, 0);

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || trusted_gpg_writable > 0 || sources_d_writable > 0) {
        verdict = "PACKAGE_TRUST_STORE_WRITABLE_EXPOSURE";
    } else if (insecure_http_repo || main_sources_insecure) {
        verdict = "PLAINTEXT_OR_UNTRUSTED_REPO_DETECTED";
    } else if (fetcher_present) {
        verdict = "REPO_TRUST_HARDENED_FETCH_TOOLS_PRESENT";
    } else {
        verdict = "PACKAGE_ACQUISITION_SURFACE_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1588\",\"fetcher_present\":%s,\"found_fetcher\":\"%s\","
             "\"trusted_gpg_files\":%d,\"trusted_gpg_writable\":%d,"
             "\"sources_d_files\":%d,\"insecure_http_or_unsigned_repo\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             fetcher_present ? "true" : "false", found_fetcher,
             trusted_gpg_files, trusted_gpg_writable,
             sources_d_files, (insecure_http_repo || main_sources_insecure) ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1588 Obtain capabilities audit (gpg_files=%d, insecure_repo=%s): %s",
             trusted_gpg_files, (insecure_http_repo || main_sources_insecure) ? "true" : "false", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1588_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "obtain_capabilities_audit", "t1588-obtain-capabilities", ctx->telemetry_json);
}

static int probe_t1588_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1588_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1588 = {
    .plugin_id           = "plugin-mitre-t1588-obtain-capabilities",
    .name                = "Obtain Capabilities Indicator Probe",
    .technique_id        = "T1588",
    .tactic              = "resource_development",
    .description         = "Empirical probe scanning APT GPG keyring/repo directories for writable trust entries or unencrypted http:// repositories and download tool availability",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1588_pre_check,
    .execute             = probe_t1588_execute,
    .gather_evidence     = probe_t1588_gather_evidence,
    .cleanup             = probe_t1588_cleanup,
    .verify_zero_residue = probe_t1588_verify_zero_residue,
};
