/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1055.009 - Proc Memory (/proc/pid/mem) Injection Audit Probe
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

static int probe_t1055_009_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1055_009_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx,
        "T1055.009",
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
        NULL,
        NULL
    );
#else
    bool mem_exists = false, mem_blocked = false;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/1/mem", &mem_exists, &mem_blocked);
    bool maps_exists = false, maps_blocked = false;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/1/maps", &maps_exists, &maps_blocked);

    int mapped_regions = 0;
    int rwx_regions = 0;
    char mbuf[4096];
    size_t mlen = 0;
    if (rico_probe_read_text_bounded("/proc/self/maps", mbuf, sizeof(mbuf), &mlen) == RICO_PROBE_OK) {
        const char *cur = mbuf;
        while (*cur != '\0') {
            mapped_regions++;
            const char *nl = strchr(cur, '\n');
            const char *rwx = strstr(cur, " rwx");
            if (rwx && (!nl || rwx < nl)) rwx_regions++;
            if (!nl) break;
            cur = nl + 1;
        }
        rico_probe_secure_zero(mbuf, sizeof(mbuf));
    }

    const char *verdict = (st1 == RICO_PATH_WRITABLE) ? "DAC_WRITE_EXPOSED" : "KERNEL_AND_DAC_POSTURE_AUDITED";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1055.009\",\"proc1_mem_status\":\"%s\",\"proc1_maps_status\":\"%s\",\"self_mapped_regions\":%d,\"self_rwx_regions\":%d,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1),
             rico_probe_path_status_str(st2),
             mapped_regions,
             rwx_regions,
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1055.009 proc memory & RWX region audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1055_009_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "proc_mem_audit", "t1055-009-procmem-audit", ctx->telemetry_json);
}

static int probe_t1055_009_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1055_009_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1055_009 = {
    .plugin_id           = "plugin-mitre-t1055-009-proc-mem",
    .name                = "Proc Memory (/proc/pid/mem) Injection Audit Probe",
    .technique_id        = "T1055.009",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe verifying unprivileged open denial on /proc/1/mem and auditing /proc/self/maps permissions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1055_009_pre_check,
    .execute             = probe_t1055_009_execute,
    .gather_evidence     = probe_t1055_009_gather_evidence,
    .cleanup             = probe_t1055_009_cleanup,
    .verify_zero_residue = probe_t1055_009_verify_zero_residue,
};
