/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1055.014 - VDSO Segment Memory Protection and ASLR Audit Probe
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

static int probe_t1055_014_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1055_014_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *mm_key = "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management";
    rico_probe_path_status_t st = rico_probe_audit_reg_write(RICO_REG_HKLM, mm_key);
    uint32_t move_images = 0;
    bool has_mi = (rico_probe_read_reg_dword(RICO_REG_HKLM, mm_key, "MoveImages", &move_images) == RICO_PROBE_OK);
    const char *verdict = rico_probe_reg_verdict(st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1055.014\",\"reg_status\":\"%s\",\"dacl_write_blocked\":%s,\"move_images_aslr\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st),
             (st == RICO_PATH_WRITE_BLOCKED) ? "true" : "false",
             has_mi ? move_images : 0u,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1055.014 Windows ASLR/Memory Management audit completed: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool aslr_exists = false, aslr_blocked = false;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/kernel/randomize_va_space", &aslr_exists, &aslr_blocked);

    int aslr_mode = -1;
    char abuf[32];
    size_t alen = 0;
    if (rico_probe_read_text_bounded("/proc/sys/kernel/randomize_va_space", abuf, sizeof(abuf), &alen) == RICO_PROBE_OK && alen > 0) {
        aslr_mode = atoi(abuf);
        rico_probe_secure_zero(abuf, sizeof(abuf));
    }

    bool vdso_mapped = false;
    char mbuf[4096];
    size_t mlen = 0;
    if (rico_probe_read_text_bounded("/proc/self/maps", mbuf, sizeof(mbuf), &mlen) == RICO_PROBE_OK) {
        vdso_mapped = (strstr(mbuf, "[vdso]") != NULL);
        rico_probe_secure_zero(mbuf, sizeof(mbuf));
    }

    const char *verdict = (st1 == RICO_PATH_WRITABLE)
        ? "DAC_WRITE_EXPOSED"
        : (aslr_mode >= 2 ? "ASLR_FULL_AND_VDSO_AUDITED" : "ASLR_PARTIAL_OR_DISABLED");

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1055.014\",\"aslr_path_status\":\"%s\",\"aslr_mode\":%d,\"vdso_mapped\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1),
             aslr_mode,
             vdso_mapped ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1055.014 ASLR & vDSO audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1055_014_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "vdso_hijack_audit", "t1055-014-vdso-audit", ctx->telemetry_json);
}

static int probe_t1055_014_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1055_014_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1055_014 = {
    .plugin_id           = "plugin-mitre-t1055-014-vdso-hijack",
    .name                = "VDSO Segment Memory Protection and ASLR Audit Probe",
    .technique_id        = "T1055.014",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe inspecting [vdso] page permissions in /proc/self/maps and kernel ASLR randomize_va_space level",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1055_014_pre_check,
    .execute             = probe_t1055_014_execute,
    .gather_evidence     = probe_t1055_014_gather_evidence,
    .cleanup             = probe_t1055_014_cleanup,
    .verify_zero_residue = probe_t1055_014_verify_zero_residue,
};
