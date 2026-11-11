/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1012 - System Security Policy and Registry Query Audit Probe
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
#include <stdbool.h>

#if defined(_WIN32)
#include <windows.h>
#endif

#include "rico_probe.h"

static int probe_t1012_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1012_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    HKEY hkey = NULL;
    LONG res = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control", 0, KEY_READ, &hkey);
    bool reg_query_ok = (res == ERROR_SUCCESS);
    if (reg_query_ok) RegCloseKey(hkey);
    const char *verdict = reg_query_ok ? "WINDOWS_REGISTRY_QUERY_SUCCESS" : "WINDOWS_REGISTRY_ACCESS_DENIED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"registry_accessible\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             reg_query_ok ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Windows Registry query policy evaluated: %s", verdict);
    return RICO_PROBE_OK;
#else
    int kptr_restrict = 0;
    int dmesg_restrict = 0;

    int fd_kptr = open("/proc/sys/kernel/kptr_restrict", O_RDONLY);
    if (fd_kptr >= 0) {
        char buf[16] = {0};
        if (read(fd_kptr, buf, sizeof(buf) - 1) > 0 && buf[0] >= "0"[0] && buf[0] <= "9"[0]) {
            kptr_restrict = (int)(buf[0] - "0"[0]);
        }
        close(fd_kptr);
    }

    int fd_dmesg = open("/proc/sys/kernel/dmesg_restrict", O_RDONLY);
    if (fd_dmesg >= 0) {
        char buf[16] = {0};
        if (read(fd_dmesg, buf, sizeof(buf) - 1) > 0 && buf[0] >= "0"[0] && buf[0] <= "9"[0]) {
            dmesg_restrict = (int)(buf[0] - "0"[0]);
        }
        close(fd_dmesg);
    }

    bool hardened = (kptr_restrict >= 1 && dmesg_restrict >= 1);
    const char *verdict = hardened ? "KERNEL_POINTER_POLICY_HARDENED" : "KERNEL_POINTER_EXPOSED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"kptr_restrict\":%d,\"dmesg_restrict\":%d,\"hardened\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             kptr_restrict, dmesg_restrict, hardened ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "System policy registry audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1012_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "policy_registry_telemetry", "sysctl-policy-registry", ctx->telemetry_json);
}

static int probe_t1012_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1012_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1012 = {
    .plugin_id           = "plugin-mitre-t1012-query-registry",
    .name                = "System Security Policy and Registry Query Audit Probe",
    .technique_id        = "T1012",
    .tactic              = "discovery",
    .description         = "Queries Windows system control registry key on Windows, or audits kptr_restrict and dmesg_restrict on Linux",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1012_pre_check,
    .execute             = probe_t1012_execute,
    .gather_evidence     = probe_t1012_gather_evidence,
    .cleanup             = probe_t1012_cleanup,
    .verify_zero_residue = probe_t1012_verify_zero_residue,
};
