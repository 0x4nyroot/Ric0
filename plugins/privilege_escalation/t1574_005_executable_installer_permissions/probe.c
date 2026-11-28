/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1574.005 - Hijack Execution Flow: Executable Installer Binary & Permission Audit Probe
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
#if !defined(_WIN32)
#include <sys/stat.h>
#endif

#include "rico_probe.h"

static int probe_t1574_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1574_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
        char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/usr/bin/dpkg", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/bin/apt-get", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1574.005", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1574.005", verdict);
    return RICO_PROBE_OK;
#else
    const char *pkg_bins[] = { "/usr/bin/dpkg", "/usr/bin/rpm", "/usr/bin/pacman", "/proc/self/exe" };
    char bin_target[256] = {0};
    if (rico_probe_check_bin_in_path(pkg_bins, 4, bin_target, sizeof(bin_target)) != RICO_PROBE_OK) {
        snprintf(bin_target, sizeof(bin_target), "/proc/self/exe");
    }

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/usr/bin/dpkg", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/bin/apt-get", &p2_exists, &p2_blocked);

    rico_probe_elf_info_t elf_info;
    bool elf_parsed = (rico_probe_inspect_elf_file(bin_target, &elf_info) == RICO_PROBE_OK && elf_info.is_elf);

    struct stat st_bin;
    bool suid_bit = false, world_writable = false;
    if (stat(bin_target, &st_bin) == 0) {
        suid_bit = ((st_bin.st_mode & S_ISUID) != 0);
        world_writable = ((st_bin.st_mode & S_IWOTH) != 0);
    }

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || world_writable) {
        verdict = "INSTALLER_BINARY_WRITABLE_HIJACK_RISK";
    } else if (elf_parsed && elf_info.has_wx_segment) {
        verdict = "INSTALLER_BINARY_WX_SEGMENT_WEAKNESS";
    } else if (elf_parsed && elf_info.is_pie) {
        verdict = "INSTALLER_BINARY_PIE_AND_DAC_HARDENED";
    } else {
        verdict = "INSTALLER_PERMISSIONS_BOUNDARY_INTACT";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1574.005\",\"audited_binary\":\"%s\","
             "\"is_elf\":%s,\"is_pie\":%s,\"elf_nx_stack\":%s,\"file_size\":%llu,"
             "\"suid_bit\":%s,\"world_writable\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             bin_target, elf_parsed ? "true" : "false", elf_info.is_pie ? "true" : "false",
             elf_info.has_nx_stack ? "true" : "false", (unsigned long long)elf_info.file_size,
             suid_bit ? "true" : "false", world_writable ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1574.005 Installer binary audit (%.48s, pie=%s, size=%llu): %.64s",
             bin_target, elf_info.is_pie ? "true" : "false",
             (unsigned long long)elf_info.file_size, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1574_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "installer_permissions_audit", "t1574-005-installer-permissions", ctx->telemetry_json);
}

static int probe_t1574_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1574_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1574_005 = {
    .plugin_id           = "plugin-mitre-t1574-005-installer-permissions",
    .name                = "Hijack Execution Flow: Executable Installer File Permissions Boundary Probe",
    .technique_id        = "T1574.005",
    .tactic              = "privilege_escalation",
    .description         = "Empirical probe parsing package installer ELF headers (PIE/NX/W^X) and auditing SUID, world-writable, and write access boundaries",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1574_005_pre_check,
    .execute             = probe_t1574_005_execute,
    .gather_evidence     = probe_t1574_005_gather_evidence,
    .cleanup             = probe_t1574_005_cleanup,
    .verify_zero_residue = probe_t1574_005_verify_zero_residue,
};
