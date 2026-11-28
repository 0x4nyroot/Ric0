/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1562.009 - Safe Mode Boot Persistence Audit Probe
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

static int probe_t1562_009_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1562_009_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool emergency_target_present = (access("/lib/systemd/system/emergency.target", F_OK) == 0 ||
                                    access("/usr/lib/systemd/system/emergency.target", F_OK) == 0);
    bool emergency_write_blocked = (access("/lib/systemd/system/emergency.target", W_OK) != 0);
    bool rescue_write_blocked = (access("/lib/systemd/system/rescue.target", W_OK) != 0);

    const char *verdict = (emergency_write_blocked && rescue_write_blocked) ?
                          "SAFE_BOOT_TARGETS_PROTECTED" : "SAFE_BOOT_TARGETS_VULNERABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"emergency_target_present\":%s,\"emergency_write_blocked\":%s,\"rescue_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             emergency_target_present ? "true" : "false",
             emergency_write_blocked ? "true" : "false",
             rescue_write_blocked ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Safe mode boot persistence audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1562_009_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "safe_mode_evidence", "t1562-009-safeboot-audit", ctx->telemetry_json);
}

static int probe_t1562_009_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1562_009_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1562_009 = {
    .plugin_id           = "plugin-mitre-t1562-009-safe-mode-persistence",
    .name                = "Safe Mode Boot Persistence Audit Probe",
    .technique_id        = "T1562.009",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing write permissions to emergency and safe mode system boot targets",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1562_009_pre_check,
    .execute             = probe_t1562_009_execute,
    .gather_evidence     = probe_t1562_009_gather_evidence,
    .cleanup             = probe_t1562_009_cleanup,
    .verify_zero_residue = probe_t1562_009_verify_zero_residue,
};
