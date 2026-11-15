/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1620 - Reflective Code Loading Indicator Probe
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

#if !defined(_WIN32)
static void t1620_scan_maps(int *total_vmas, int *rwx_count, int *memfd_count) {
    *total_vmas = 0;
    *rwx_count = 0;
    *memfd_count = 0;
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return;
    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL) {
        (*total_vmas)++;
        if (strstr(line, " rwx") != NULL) (*rwx_count)++;
        if (strstr(line, "/memfd:") != NULL || strstr(line, "[memfd:") != NULL) (*memfd_count)++;
    }
    fclose(fp);
    rico_probe_secure_zero(line, sizeof(line));
}
#endif

static int probe_t1620_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1620_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    DWORD dep_flags = 0;
    BOOL dep_perm = FALSE;
    BOOL dep_ok = GetProcessDEPPolicy(GetCurrentProcess(), &dep_flags, &dep_perm);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\WTDS\\Components");
    const char *verdict = (dep_ok && (dep_flags & PROCESS_DEP_ENABLE) == 0)
        ? "PROCESS_DEP_NX_DISABLED"
        : (reg_st == RICO_PATH_WRITABLE ? "WTDS_POLICY_WRITABLE" : "MEMORY_WX_AND_NX_HARDENED");
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1620\","
             "\"dep_flags\":%u,\"dep_permanent\":%s,\"reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)dep_flags, dep_perm ? "true" : "false",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1620 Windows NX/DEP reflective loading audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/self/maps", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/vm/mmap_min_addr", &p2_exists, &p2_blocked);

    int total_vmas = 0, rwx_count = 0, memfd_count = 0;
    t1620_scan_maps(&total_vmas, &rwx_count, &memfd_count);

    int mmap_min_addr = -1, randomize_va = -1;
    (void)rico_probe_read_sysctl_int("/proc/sys/vm/mmap_min_addr", &mmap_min_addr);
    (void)rico_probe_read_sysctl_int("/proc/sys/kernel/randomize_va_space", &randomize_va);

    rico_probe_elf_info_t elf_info;
    (void)rico_probe_inspect_elf_file("/proc/self/exe", &elf_info);

    const char *verdict;
    if (rwx_count > 0 || memfd_count > 0 || elf_info.has_wx_segment) {
        verdict = "REFLECTIVE_RWX_OR_MEMFD_DETECTED";
    } else if (!elf_info.has_nx_stack || mmap_min_addr == 0 || randomize_va == 0) {
        verdict = "EXEC_STACK_OR_ASLR_HARDENING_WEAK";
    } else {
        verdict = "MEMORY_WX_AND_NX_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1620\",\"total_vmas\":%d,\"rwx_regions\":%d,"
             "\"memfd_regions\":%d,\"mmap_min_addr\":%d,\"randomize_va_space\":%d,"
             "\"elf_nx_stack\":%s,\"elf_wx_segment\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             total_vmas, rwx_count, memfd_count, mmap_min_addr, randomize_va,
             elf_info.has_nx_stack ? "true" : "false", elf_info.has_wx_segment ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1620 Reflective code loading audit (vmas=%d, rwx=%d, memfd=%d): %s",
             total_vmas, rwx_count, memfd_count, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1620_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "reflective_code_loading_indicator", "t1620-reflective-loading", ctx->telemetry_json);
}

static int probe_t1620_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1620_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1620 = {
    .plugin_id           = "plugin-mitre-t1620-reflective-loading",
    .name                = "Reflective Code Loading Indicator Probe",
    .technique_id        = "T1620",
    .tactic              = "defense_evasion",
    .description         = "Empirical probe scanning full /proc/self/maps for anonymous rwxp or memfd_create mappings, ELF NX/W^X headers, ASLR, and mmap_min_addr",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1620_pre_check,
    .execute             = probe_t1620_execute,
    .gather_evidence     = probe_t1620_gather_evidence,
    .cleanup             = probe_t1620_cleanup,
    .verify_zero_residue = probe_t1620_verify_zero_residue,
};
