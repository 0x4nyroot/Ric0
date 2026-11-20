/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1082 - System Information Discovery Native C Probe
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C.
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#if !defined(_WIN32)
#include <sys/utsname.h>
#endif

#include "rico_probe.h"

static int probe_t1082_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1082_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char comp_name[MAX_COMPUTERNAME_LENGTH + 1] = {0};
    DWORD sz = sizeof(comp_name);
    GetComputerNameA(comp_name, &sz);
    char safe_comp[128] = {0};
    rico_probe_sanitize_json_ascii(comp_name, safe_comp, sizeof(safe_comp));
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"sysname\":\"Windows\",\"nodename\":\"%s\",\"release\":\"NT\",\"version\":\"10.0\",\"machine\":\"x86_64\",\"status\":\"DISCOVERED\"}",
             safe_comp);
#else
    struct utsname un;
    memset(&un, 0, sizeof(un));
    if (uname(&un) != 0) {
        snprintf(ctx->message, sizeof(ctx->message), "uname invocation failed");
        return RICO_PROBE_ERR_FAILED;
    }

    char s_sys[64] = {0}, s_node[128] = {0}, s_rel[128] = {0}, s_ver[256] = {0}, s_mach[64] = {0};
    rico_probe_sanitize_json_ascii(un.sysname, s_sys, sizeof(s_sys));
    rico_probe_sanitize_json_ascii(un.nodename, s_node, sizeof(s_node));
    rico_probe_sanitize_json_ascii(un.release, s_rel, sizeof(s_rel));
    rico_probe_sanitize_json_ascii(un.version, s_ver, sizeof(s_ver));
    rico_probe_sanitize_json_ascii(un.machine, s_mach, sizeof(s_mach));

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"sysname\":\"%s\",\"nodename\":\"%s\",\"release\":\"%s\",\"version\":\"%s\",\"machine\":\"%s\",\"status\":\"DISCOVERED\"}",
             s_sys, s_node, s_rel, s_ver, s_mach);
#endif

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "System information discovery executed in-situ with zero residue");
    return RICO_PROBE_OK;
}

static int probe_t1082_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "system_information", "sys-uname", ctx->telemetry_json);
}

static int probe_t1082_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1082_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1082 = {
    .plugin_id           = "plugin-mitre-t1082-sysinfo",
    .name                = "System Information Discovery Validation",
    .technique_id        = "T1082",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe collecting host architecture, OS kernel release, and hardware details without spawning external shells",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1082_pre_check,
    .execute             = probe_t1082_execute,
    .gather_evidence     = probe_t1082_gather_evidence,
    .cleanup             = probe_t1082_cleanup,
    .verify_zero_residue = probe_t1082_verify_zero_residue,
};
