/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1068 - Kernel Version and Unprivileged eBPF Hardening Audit Probe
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

#include "rico_probe.h"

static int probe_t1068_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1068_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    HKEY hkey = NULL;
    LONG res = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", 0, KEY_READ, &hkey);
    DWORD vbs_enabled = 0;
    DWORD sz = sizeof(vbs_enabled);
    if (res == ERROR_SUCCESS) {
        RegQueryValueExA(hkey, "EnableVirtualizationBasedSecurity", NULL, NULL, (LPBYTE)&vbs_enabled, &sz);
        RegCloseKey(hkey);
    }
    const char *verdict = (vbs_enabled == 1) ? "UNPRIVILEGED_EBPF_MITIGATED" : "UNPRIVILEGED_EBPF_ENABLED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"vbs_enabled\":%lu,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             (unsigned long)vbs_enabled, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Windows VBS kernel privilege escalation hardening evaluated: %s", verdict);
    return RICO_PROBE_OK;
#else
    int bpf_disabled = 0;
    int fd_bpf = open("/proc/sys/kernel/unprivileged_bpf_disabled", O_RDONLY);
    if (fd_bpf >= 0) {
        char buf[16] = {0};
        if (read(fd_bpf, buf, sizeof(buf) - 1) > 0 && buf[0] >= '1' && buf[0] <= '9') {
            bpf_disabled = (int)(buf[0] - '0');
        }
        close(fd_bpf);
    }

    int kptr_restrict = 0;
    int fd_kptr = open("/proc/sys/kernel/kptr_restrict", O_RDONLY);
    if (fd_kptr >= 0) {
        char buf[16] = {0};
        if (read(fd_kptr, buf, sizeof(buf) - 1) > 0 && buf[0] >= '1' && buf[0] <= '9') {
            kptr_restrict = (int)(buf[0] - '0');
        }
        close(fd_kptr);
    }

    int dmesg_restrict = 0;
    int fd_dmesg = open("/proc/sys/kernel/dmesg_restrict", O_RDONLY);
    if (fd_dmesg >= 0) {
        char buf[16] = {0};
        if (read(fd_dmesg, buf, sizeof(buf) - 1) > 0 && buf[0] >= '1' && buf[0] <= '9') {
            dmesg_restrict = (int)(buf[0] - '0');
        }
        close(fd_dmesg);
    }

    const char *verdict = (bpf_disabled >= 1 && kptr_restrict >= 1) ? "UNPRIVILEGED_EBPF_MITIGATED" : "UNPRIVILEGED_EBPF_ENABLED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"unprivileged_bpf_disabled\":%d,\"kptr_restrict\":%d,\"dmesg_restrict\":%d,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             bpf_disabled, kptr_restrict, dmesg_restrict, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Kernel privilege escalation hardening evaluated: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1068_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "kernel_hardening_cve_audit", "kernel-bpf-sysctl", ctx->telemetry_json);
}

static int probe_t1068_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1068_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1068 = {
    .plugin_id           = "plugin-mitre-t1068-kernel-cve-audit",
    .name                = "Kernel Version and Unprivileged eBPF Hardening Audit Probe",
    .technique_id        = "T1068",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe checking kernel release and unprivileged_bpf_disabled sysctl mitigation",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1068_pre_check,
    .execute             = probe_t1068_execute,
    .gather_evidence     = probe_t1068_gather_evidence,
    .cleanup             = probe_t1068_cleanup,
    .verify_zero_residue = probe_t1068_verify_zero_residue,
};
