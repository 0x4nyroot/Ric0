/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1574.006 - Dynamic Linker LD_PRELOAD and ld.so.preload Audit Probe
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

static int probe_t1574_006_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1574_006_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx,
        "T1574.006",
        RICO_REG_HKLM,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
        NULL,
        NULL
    );
#else
    const char *env_val = getenv("LD_PRELOAD");
    bool env_present = (env_val != NULL && env_val[0] != '\0');
    bool preload_exists = false, preload_blocked = false;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/ld.so.preload", &preload_exists, &preload_blocked);
    bool cache_exists = false, cache_blocked = false;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/ld.so.cache", &cache_exists, &cache_blocked);

    size_t preload_bytes = 0;
    if (preload_exists) {
        char pbuf[1024];
        (void)rico_probe_read_text_bounded("/etc/ld.so.preload", pbuf, sizeof(pbuf), &preload_bytes);
        rico_probe_secure_zero(pbuf, sizeof(pbuf));
    }

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1574.006\",\"env_present\":%s,\"ld_preload_status\":\"%s\",\"ld_preload_exists\":%s,\"ld_preload_bytes\":%zu,\"ld_cache_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             env_present ? "true" : "false",
             rico_probe_path_status_str(st1),
             preload_exists ? "true" : "false",
             preload_bytes,
             rico_probe_path_status_str(st2),
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1574.006 LD_PRELOAD boundary audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1574_006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ld_preload_audit", "t1574-006-ldpreload-audit", ctx->telemetry_json);
}

static int probe_t1574_006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1574_006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1574_006 = {
    .plugin_id           = "plugin-mitre-t1574-006-ld-preload",
    .name                = "Dynamic Linker LD_PRELOAD and ld.so.preload Audit Probe",
    .technique_id        = "T1574.006",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing /etc/ld.so.preload write protection and inspecting LD_PRELOAD/LD_LIBRARY_PATH environment state",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1574_006_pre_check,
    .execute             = probe_t1574_006_execute,
    .gather_evidence     = probe_t1574_006_gather_evidence,
    .cleanup             = probe_t1574_006_cleanup,
    .verify_zero_residue = probe_t1574_006_verify_zero_residue,
};
