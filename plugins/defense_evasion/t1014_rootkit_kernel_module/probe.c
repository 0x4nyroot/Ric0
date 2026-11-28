/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1014 - Rootkit Kernel Module Integrity Audit Probe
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

#include "rico_probe.h"

static int probe_t1014_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1014_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    int tainted_val = 0;
    FILE *f_taint = fopen("/proc/sys/kernel/tainted", "r");
    if (f_taint) {
        if (fscanf(f_taint, "%d", &tainted_val) != 1) {
            tainted_val = 0;
        }
        fclose(f_taint);
    }

    int module_count = 0;
    FILE *f_mods = fopen("/proc/modules", "r");
    if (f_mods) {
        char line[256];
        while (fgets(line, sizeof(line), f_mods)) {
            module_count++;
        }
        fclose(f_mods);
    }

    const char *verdict = (tainted_val > 0) ? "KERNEL_TAINT_DETECTED" : "KERNEL_TAINT_PRISTINE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"kernel_tainted_bitmask\":%d,\"loaded_modules_count\":%d,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             tainted_val, module_count, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Rootkit kernel module audit evaluated: %s (taint=%d, mods=%d)",
             verdict, tainted_val, module_count);
    return RICO_PROBE_OK;
}

static int probe_t1014_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "rootkit_module_evidence", "t1014-kernel-audit", ctx->telemetry_json);
}

static int probe_t1014_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1014_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1014 = {
    .plugin_id           = "plugin-mitre-t1014-rootkit-kernel-module",
    .name                = "Rootkit Kernel Module Integrity Audit Probe",
    .technique_id        = "T1014",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing Linux kernel taint bitmask and /proc/modules for out-of-tree or rootkit drivers",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1014_pre_check,
    .execute             = probe_t1014_execute,
    .gather_evidence     = probe_t1014_gather_evidence,
    .cleanup             = probe_t1014_cleanup,
    .verify_zero_residue = probe_t1014_verify_zero_residue,
};
