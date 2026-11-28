/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1497.001 - Virtualization and Sandbox Hardware Threshold Audit Probe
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

static int probe_t1497_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1497_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0");
    SYSTEM_INFO sys_info;
    GetSystemInfo(&sys_info);
    unsigned long cpu_count = (unsigned long)sys_info.dwNumberOfProcessors;

    MEMORYSTATUSEX mem_stat;
    memset(&mem_stat, 0, sizeof(mem_stat));
    mem_stat.dwLength = sizeof(mem_stat);
    unsigned long long mem_total_mb = 0;
    if (GlobalMemoryStatusEx(&mem_stat)) {
        mem_total_mb = (unsigned long long)(mem_stat.ullTotalPhys / (1024ULL * 1024ULL));
    }
    bool low_resource_profile = (cpu_count > 0 && cpu_count < 2) || (mem_total_mb > 0 && mem_total_mb < 2048ULL);
    const char *verdict = rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1497.001\",\"reg_status\":\"%s\","
             "\"dacl_write_blocked\":%s,\"cpu_count\":%lu,\"mem_total_mb\":%llu,"
             "\"low_resource_sandbox_profile\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st),
             (reg_st != RICO_PATH_WRITABLE) ? "true" : "false",
             cpu_count, mem_total_mb,
             low_resource_profile ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1497.001 Windows sandbox hardware audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/meminfo", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/cpuinfo", &p2_exists, &p2_blocked);

    long cpu_count = sysconf(_SC_NPROCESSORS_ONLN);
    unsigned long long mem_total_mb = 0;
    bool meminfo_readable = false;

    char mem_buf[2048];
    size_t mem_len = 0;
    if (rico_probe_read_text_bounded("/proc/meminfo", mem_buf, sizeof(mem_buf), &mem_len) == 0 && mem_len > 0) {
        meminfo_readable = true;
        const char *mt = strstr(mem_buf, "MemTotal:");
        if (mt) {
            unsigned long long kb = strtoull(mt + 9, NULL, 10);
            mem_total_mb = kb / 1024ULL;
        }
    }
    rico_probe_secure_zero(mem_buf, sizeof(mem_buf));

    bool hypervisor_flag = false;
    char cpu_buf[4096];
    size_t cpu_len = 0;
    if (rico_probe_read_text_bounded("/proc/cpuinfo", cpu_buf, sizeof(cpu_buf), &cpu_len) == 0 && cpu_len > 0) {
        hypervisor_flag = (strstr(cpu_buf, "hypervisor") != NULL);
    }
    rico_probe_secure_zero(cpu_buf, sizeof(cpu_buf));

    bool low_resource_profile = ((cpu_count > 0 && cpu_count < 2) || (mem_total_mb > 0 && mem_total_mb < 2048ULL));
    const char *verdict = rico_probe_boundary_verdict(st1, st2);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1497.001\",\"meminfo_status\":\"%s\",\"cpuinfo_status\":\"%s\","
             "\"meminfo_readable\":%s,\"cpu_count\":%ld,\"mem_total_mb\":%llu,"
             "\"hypervisor_cpu_flag\":%s,\"low_resource_sandbox_profile\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             meminfo_readable ? "true" : "false", cpu_count, mem_total_mb,
             hypervisor_flag ? "true" : "false", low_resource_profile ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1497.001 sandbox hardware threshold audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1497_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "sandbox_system_checks", "t1497-001-sandbox-audit", ctx->telemetry_json);
}

static int probe_t1497_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1497_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1497_001 = {
    .plugin_id           = "plugin-mitre-t1497-001-sandbox-sys",
    .name                = "Virtualization and Sandbox Hardware Threshold Audit Probe",
    .technique_id        = "T1497.001",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe evaluating CPU core count and /proc/meminfo physical memory against sandbox evasion thresholds",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1497_001_pre_check,
    .execute             = probe_t1497_001_execute,
    .gather_evidence     = probe_t1497_001_gather_evidence,
    .cleanup             = probe_t1497_001_cleanup,
    .verify_zero_residue = probe_t1497_001_verify_zero_residue,
};
