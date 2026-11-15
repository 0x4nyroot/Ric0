/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1497 - Virtualization and Sandbox Evasion DMI, CPUID Flag & Container Audit Probe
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
#include <unistd.h>
#endif

#include "rico_probe.h"

static int probe_t1497_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1497_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char sys_vendor[128] = {0}, bios_vendor[128] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemManufacturer", sys_vendor, sizeof(sys_vendor));
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSVendor", bios_vendor, sizeof(bios_vendor));
    bool vm_hit = (strcasestr(sys_vendor, "VMware") != NULL || strcasestr(sys_vendor, "QEMU") != NULL ||
                   strcasestr(sys_vendor, "VirtualBox") != NULL || strcasestr(sys_vendor, "Xen") != NULL ||
                   strcasestr(bios_vendor, "SeaBIOS") != NULL);
    const char *verdict = vm_hit ? "HYPERVISOR_DMI_VENDOR_DETECTED" : "BARE_METAL_OR_MASKED_BIOS";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1497\","
             "\"vm_indicator_detected\":%s,\"system_manufacturer\":\"%s\","
             "\"bios_vendor\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             vm_hit ? "true" : "false", sys_vendor, bios_vendor, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1497 Windows VM/DMI audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/sys/class/dmi/id/product_name", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/cpuinfo", &p2_exists, &p2_blocked);

    const char *cpu_tokens[] = { "hypervisor", "QEMU", "VMware", "KVMKVMKVM", "Microsoft Hv" };
    bool cpu_hv = false;
    size_t cpu_bytes = 0;
    char cpu_match[64] = {0};
    (void)rico_probe_scan_file_tokens("/proc/cpuinfo", cpu_tokens, 5, &cpu_hv, &cpu_bytes, cpu_match, sizeof(cpu_match));

    const char *dmi_tokens[] = { "QEMU", "VMware", "VirtualBox", "KVM", "Xen", "Bochs", "Google", "Amazon", "Microsoft", "Parallels" };
    bool dmi_hv = false;
    size_t dmi_bytes = 0;
    char dmi_match[64] = {0};
    (void)rico_probe_scan_file_tokens("/sys/class/dmi/id/product_name", dmi_tokens, 10, &dmi_hv, &dmi_bytes, dmi_match, sizeof(dmi_match));
    if (!dmi_hv) {
        (void)rico_probe_scan_file_tokens("/sys/class/dmi/id/sys_vendor", dmi_tokens, 10, &dmi_hv, NULL, dmi_match, sizeof(dmi_match));
    }

    bool container_env = (access("/.dockerenv", F_OK) == 0 || access("/run/.containerenv", F_OK) == 0);

    const char *verdict;
    if (cpu_hv || dmi_hv || container_env) {
        verdict = "VIRTUALIZATION_OR_CONTAINER_DETECTED";
    } else {
        verdict = "BARE_METAL_OR_MASKED_ENVIRONMENT";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1497\",\"cpuinfo_hypervisor_flag\":%s,\"cpuinfo_bytes\":%zu,\"cpu_match\":\"%s\","
             "\"dmi_vm_vendor_detected\":%s,\"dmi_match\":\"%s\",\"container_marker\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             cpu_hv ? "true" : "false", cpu_bytes, cpu_match,
             dmi_hv ? "true" : "false", dmi_match, container_env ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1497 Virtualization/Sandbox indicator audit (cpu_hv=%s, dmi_hv=%s, container=%s): %s",
             cpu_hv ? "true" : "false", dmi_hv ? "true" : "false",
             container_env ? "true" : "false", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1497_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "virtualization_sandbox_evasion", "t1497-sandbox-evasion", ctx->telemetry_json);
}

static int probe_t1497_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1497_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1497 = {
    .plugin_id           = "plugin-mitre-t1497-virtualization-sandbox-evasion",
    .name                = "Virtualization and Sandbox Evasion DMI and Hypervisor Indicator Probe",
    .technique_id        = "T1497",
    .tactic              = "defense_evasion",
    .description         = "Empirical probe scanning /proc/cpuinfo hypervisor flags, DMI product/sys_vendor strings, and container runtime markers",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1497_pre_check,
    .execute             = probe_t1497_execute,
    .gather_evidence     = probe_t1497_gather_evidence,
    .cleanup             = probe_t1497_cleanup,
    .verify_zero_residue = probe_t1497_verify_zero_residue,
};
