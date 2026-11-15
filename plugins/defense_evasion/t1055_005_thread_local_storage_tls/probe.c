/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1055.005 - Process Injection: Thread Local Storage TLS Segment & Boundary Probe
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
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1055_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1055_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Kernel");
    const char *verdict = (st == RICO_PATH_WRITABLE) ? "KERNEL_SESSION_REG_WRITABLE" : "WINDOWS_KERNEL_SESSION_HARDENED";
    char telemetry[512];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1055.005\",\"reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1055.005 Windows TLS/Kernel session audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/kernel/yama/ptrace_scope", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/self/maps", &p2_exists, &p2_blocked);

    int ptrace_scope = -1;
    (void)rico_probe_read_sysctl_int("/proc/sys/kernel/yama/ptrace_scope", &ptrace_scope);

    char bin_path[256] = "/proc/self/exe";
    (void)rico_probe_param_get_str(ctx->params_json, "binary_path", bin_path, sizeof(bin_path), "/proc/self/exe");

    rico_probe_elf_info_t elf;
    memset(&elf, 0, sizeof(elf));
    (void)rico_probe_inspect_elf_file(bin_path, &elf);

    const char *verdict;
    if (elf.is_elf && elf.has_wx_segment) {
        verdict = "ELF_WRITABLE_EXECUTABLE_SEGMENT_EXPOSURE";
    } else if (ptrace_scope == 0) {
        verdict = "YAMA_PTRACE_SCOPE_ZERO_UNRESTRICTED";
    } else if (elf.is_elf) {
        verdict = elf.has_pt_tls ? "ELF_PT_TLS_PRESENT_WX_HARDENED" : "ELF_NO_PT_TLS_HARDENED";
    } else {
        verdict = rico_probe_boundary_verdict(st1, st2);
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1055.005\",\"elf_parsed\":%s,\"has_pt_tls\":%s,\"has_wx_segment\":%s,"
             "\"is_pie\":%s,\"ptrace_scope\":%d,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             elf.is_elf ? "true" : "false", elf.has_pt_tls ? "true" : "false",
             elf.has_wx_segment ? "true" : "false", elf.is_pie ? "true" : "false", ptrace_scope,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1055.005 ELF PT_TLS & Yama ptrace_scope audit (pt_tls=%s, ptrace_scope=%d): %s",
             elf.has_pt_tls ? "yes" : "no", ptrace_scope, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1055_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "tls_callback_injection_audit", "t1055-005-tls-callback", ctx->telemetry_json);
}

static int probe_t1055_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1055_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1055_005 = {
    .plugin_id           = "plugin-mitre-t1055-005-tls-callback",
    .name                = "Process Injection: Thread Local Storage TLS Callback Probe",
    .technique_id        = "T1055.005",
    .tactic              = "defense_evasion",
    .description         = "Atomic probe parsing /proc/self/exe ELF PT_TLS headers, Yama ptrace_scope, and Windows kernel session registry boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1055_005_pre_check,
    .execute             = probe_t1055_005_execute,
    .gather_evidence     = probe_t1055_005_gather_evidence,
    .cleanup             = probe_t1055_005_cleanup,
    .verify_zero_residue = probe_t1055_005_verify_zero_residue,
};
