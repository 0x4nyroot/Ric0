/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1547.006 - Kernel Modules and Extensions Autoload Audit Probe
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

static int probe_t1547_006_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1547_006_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx,
        "T1547.006",
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\GroupOrderList",
        NULL,
        NULL
    );
#else
    bool p1_exists = false, p1_blocked = false;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/modules-load.d", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = false;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/modprobe.d", &p2_exists, &p2_blocked);

    int modules_disabled = -1;
    char kbuf[32];
    size_t klen = 0;
    if (rico_probe_read_text_bounded("/proc/sys/kernel/modules_disabled", kbuf, sizeof(kbuf), &klen) == RICO_PROBE_OK && klen > 0) {
        modules_disabled = atoi(kbuf);
        rico_probe_secure_zero(kbuf, sizeof(kbuf));
    }

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    if (st1 != RICO_PATH_WRITABLE && st2 != RICO_PATH_WRITABLE) {
        verdict = (modules_disabled == 1) ? "KERNEL_MODULES_LOCKED" : "KERNEL_MODULES_LOADABLE_DAC_PROTECTED";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1547.006\",\"modules_disabled\":%d,\"modules_load_d_status\":\"%s\",\"modprobe_d_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             modules_disabled,
             rico_probe_path_status_str(st1),
             rico_probe_path_status_str(st2),
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1547.006 kernel module posture audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1547_006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "kernel_module_autoload_audit", "t1547-006-kmod-audit", ctx->telemetry_json);
}

static int probe_t1547_006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1547_006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1547_006 = {
    .plugin_id           = "plugin-mitre-t1547-006-kernel-modules",
    .name                = "Kernel Modules and Extensions Autoload Audit Probe",
    .technique_id        = "T1547.006",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing kernel module autoload directories (/etc/modules-load.d, /etc/modprobe.d) and modules_disabled sysctl",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1547_006_pre_check,
    .execute             = probe_t1547_006_execute,
    .gather_evidence     = probe_t1547_006_gather_evidence,
    .cleanup             = probe_t1547_006_cleanup,
    .verify_zero_residue = probe_t1547_006_verify_zero_residue,
};
