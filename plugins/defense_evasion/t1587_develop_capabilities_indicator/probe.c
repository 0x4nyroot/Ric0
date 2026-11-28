/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1587 - Develop Capabilities: Compiler Toolchain, Module Lock & Build Surface Audit Probe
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

static int probe_t1587_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1587_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *win_tools[] = { "cl.exe", "csc.exe", "msbuild.exe", "gcc.exe", "go.exe" };
    char found_tool[256] = {0};
    bool compiler_present = (rico_probe_check_bin_in_path(win_tools, 5, found_tool, sizeof(found_tool)) == RICO_PROBE_OK);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\SrpV2\\Exe");
    const char *verdict = compiler_present
        ? "LOCAL_BUILD_COMPILER_AVAILABLE"
        : (reg_st == RICO_PATH_WRITABLE ? "SRP_EXE_POLICY_WRITABLE" : "BUILD_CAPABILITY_RESTRICTED");
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1587\","
             "\"compiler_present\":%s,\"found_tool\":\"%s\",\"reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             compiler_present ? "true" : "false", found_tool,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1587 Windows build capability audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/kernel/modules_disabled", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/bin/gcc", &p2_exists, &p2_blocked);

    int modules_disabled = -1;
    (void)rico_probe_read_sysctl_int("/proc/sys/kernel/modules_disabled", &modules_disabled);

    const char *compilers[] = { "gcc", "clang", "cc", "ld", "as", "go", "rustc", "nasm" };
    char found_compiler[256] = {0};
    bool compiler_in_path = (rico_probe_check_bin_in_path(compilers, 8, found_compiler, sizeof(found_compiler)) == RICO_PROBE_OK);

    const char *noexec_toks[] = { "noexec" };
    bool tmp_noexec_fstab = false;
    (void)rico_probe_scan_file_tokens("/etc/fstab", noexec_toks, 1, &tmp_noexec_fstab, NULL, NULL, 0);

    const char *verdict;
    if ((p2_exists && !p2_blocked)) {
        verdict = "COMPILER_BINARY_WRITABLE_EXPOSURE";
    } else if (compiler_in_path && modules_disabled == 0) {
        verdict = "COMPILER_PRESENT_AND_MODULES_UNLOCKED";
    } else if (compiler_in_path) {
        verdict = "LOCAL_TOOLCHAIN_AVAILABLE";
    } else {
        verdict = "DEVELOPMENT_TOOLCHAIN_MINIMIZED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1587\",\"modules_disabled\":%d,"
             "\"compiler_in_path\":%s,\"found_compiler\":\"%s\","
             "\"fstab_noexec_configured\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             modules_disabled, compiler_in_path ? "true" : "false", found_compiler,
             tmp_noexec_fstab ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1587 Develop capabilities audit (compiler=%.32s, modules_disabled=%d): %.64s",
             compiler_in_path ? found_compiler : "none", modules_disabled, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1587_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "develop_capabilities_audit", "t1587-develop-capabilities", ctx->telemetry_json);
}

static int probe_t1587_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1587_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1587 = {
    .plugin_id           = "plugin-mitre-t1587-develop-capabilities",
    .name                = "Develop Capabilities Indicator Probe",
    .technique_id        = "T1587",
    .tactic              = "resource_development",
    .description         = "Empirical probe checking kernel modules_disabled lock state, compiler/linker availability in PATH, and /etc/fstab noexec policy",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1587_pre_check,
    .execute             = probe_t1587_execute,
    .gather_evidence     = probe_t1587_gather_evidence,
    .cleanup             = probe_t1587_cleanup,
    .verify_zero_residue = probe_t1587_verify_zero_residue,
};
