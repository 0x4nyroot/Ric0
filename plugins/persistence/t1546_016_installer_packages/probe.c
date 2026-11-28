/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1546.016 - Event Triggered Execution: Installer Packages Hook Script Audit Probe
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

static int probe_t1546_016_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_016_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t always_elev = 0;
    bool elev_ok = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
        "AlwaysInstallElevated", &always_elev) == RICO_PROBE_OK);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer");
    const char *verdict = (elev_ok && always_elev == 1)
        ? "MSI_ALWAYS_INSTALL_ELEVATED_ENABLED"
        : (reg_st == RICO_PATH_WRITABLE ? "MSI_POLICY_REG_WRITABLE" : "INSTALLER_POLICY_HARDENED");
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1546.016\","
             "\"always_install_elevated\":%u,\"reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)always_elev, rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1546.016 Windows MSI AlwaysInstallElevated audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/apt/apt.conf.d", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/lib/dpkg/info", &p2_exists, &p2_blocked);

    int apt_files = 0, apt_writable = 0;
    bool hook_found = false;
    char hook_file[128] = {0};
    (void)rico_probe_scan_dir_directive("/etc/apt/apt.conf.d", "Pre-Invoke", &apt_files, &apt_writable, &hook_found, hook_file, sizeof(hook_file));
    if (!hook_found) {
        (void)rico_probe_scan_dir_directive("/etc/apt/apt.conf.d", "Post-Invoke", NULL, NULL, &hook_found, hook_file, sizeof(hook_file));
    }

    int dpkg_files = 0, dpkg_writable = 0;
    (void)rico_probe_scan_dir_directive("/var/lib/dpkg/info", NULL, &dpkg_files, &dpkg_writable, NULL, NULL, 0);

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || apt_writable > 0 || dpkg_writable > 0) {
        verdict = "INSTALLER_HOOK_DIR_WRITABLE_EXPOSURE";
    } else if (hook_found) {
        verdict = "APT_INVOKE_HOOK_CONFIGURED_INTACT";
    } else {
        verdict = "INSTALLER_PACKAGE_HOOKS_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1546.016\",\"apt_conf_files\":%d,\"apt_conf_writable\":%d,"
             "\"invoke_hook_found\":%s,\"hook_file\":\"%s\","
             "\"dpkg_info_files\":%d,\"dpkg_info_writable\":%d,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             apt_files, apt_writable, hook_found ? "true" : "false", hook_file,
             dpkg_files, dpkg_writable,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1546.016 Installer hook audit (apt_files=%d, writable=%d, hook=%s): %s",
             apt_files, apt_writable, hook_found ? "true" : "false", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1546_016_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "installer_packages_hook_audit", "t1546-016-installer-packages", ctx->telemetry_json);
}

static int probe_t1546_016_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1546_016_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1546_016 = {
    .plugin_id           = "plugin-mitre-t1546-016-installer-packages",
    .name                = "Event Triggered Execution: Installer Packages Hook Script Boundary Probe",
    .technique_id        = "T1546.016",
    .tactic              = "persistence",
    .description         = "Empirical probe scanning /etc/apt/apt.conf.d Pre/Post-Invoke hooks, /var/lib/dpkg/info scripts, and Windows AlwaysInstallElevated registry state",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1546_016_pre_check,
    .execute             = probe_t1546_016_execute,
    .gather_evidence     = probe_t1546_016_gather_evidence,
    .cleanup             = probe_t1546_016_cleanup,
    .verify_zero_residue = probe_t1546_016_verify_zero_residue,
};
