/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.004 - Compile After Delivery Toolchain Audit Probe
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

#include "rico_probe.h"

static int probe_t1027_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool gcc_found = (access("/usr/bin/gcc", X_OK) == 0 || access("/bin/gcc", X_OK) == 0);
    bool clang_found = (access("/usr/bin/clang", X_OK) == 0 || access("/bin/clang", X_OK) == 0);
    bool make_found = (access("/usr/bin/make", X_OK) == 0 || access("/bin/make", X_OK) == 0);
    bool rustc_found = (access("/usr/bin/rustc", X_OK) == 0);

    int compiler_count = (gcc_found ? 1 : 0) + (clang_found ? 1 : 0) +
                         (make_found ? 1 : 0) + (rustc_found ? 1 : 0);

    const char *verdict = (compiler_count > 0) ? "ON_TARGET_TOOLCHAIN_AVAILABLE" : "NO_ON_TARGET_COMPILERS";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"gcc\":%s,\"clang\":%s,\"make\":%s,\"rustc\":%s,\"compilers_count\":%d,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             gcc_found ? "true" : "false", clang_found ? "true" : "false",
             make_found ? "true" : "false", rustc_found ? "true" : "false",
             compiler_count, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Compile after delivery toolchain audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1027_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "compile_delivery_evidence", "t1027-004-compiler-audit", ctx->telemetry_json);
}

static int probe_t1027_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_004 = {
    .plugin_id           = "plugin-mitre-t1027-004-compile-after-delivery",
    .name                = "Compile After Delivery Toolchain Audit Probe",
    .technique_id        = "T1027.004",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing presence and unprivileged execution rights of on-target compilers (gcc, clang, make)",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_004_pre_check,
    .execute             = probe_t1027_004_execute,
    .gather_evidence     = probe_t1027_004_gather_evidence,
    .cleanup             = probe_t1027_004_cleanup,
    .verify_zero_residue = probe_t1027_004_verify_zero_residue,
};
