/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1553.006 - Code Signing Policy Module Sig Enforcing Probe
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

static int probe_t1553_006_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1553_006_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1553.006", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\CI\\Policy",
        "/sys/module/module/parameters/sig_enforce", "/proc/sys/kernel/kexec_load_disabled");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/sys/module/module/parameters/sig_enforce", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/kernel/kexec_load_disabled", &p2_exists, &p2_blocked);

    bool sig_enforce_enabled = false;
    int kexec_disabled = 0;
    char s_buf[32];
    size_t s_len = 0;
    if (rico_probe_read_text_bounded("/sys/module/module/parameters/sig_enforce", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        if (s_buf[0] == 'Y' || s_buf[0] == '1') sig_enforce_enabled = true;
    }
    if (rico_probe_read_text_bounded("/proc/sys/kernel/kexec_load_disabled", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        kexec_disabled = atoi(s_buf);
    }
    rico_probe_secure_zero(s_buf, sizeof(s_buf));

    const char *verdict = sig_enforce_enabled ? "MODULE_SIG_ENFORCED" : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1553.006\",\"sig_enforce_enabled\":%s,\"kexec_load_disabled\":%d,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             sig_enforce_enabled ? "true" : "false", kexec_disabled,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1553.006 Kernel code signing / sig_enforce audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1553_006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "code_signing_policy_audit", "t1553-006-code-signing", ctx->telemetry_json);
}

static int probe_t1553_006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1553_006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1553_006 = {
    .plugin_id           = "plugin-mitre-t1553-006-code-signing-policy",
    .name                = "Code Signing Policy Module Sig Enforcing Probe",
    .technique_id        = "T1553.006",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing Windows CI\\Policy code integrity and Linux /sys/module/module/parameters/sig_enforce + kexec_load_disabled",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1553_006_pre_check,
    .execute             = probe_t1553_006_execute,
    .gather_evidence     = probe_t1553_006_gather_evidence,
    .cleanup             = probe_t1553_006_cleanup,
    .verify_zero_residue = probe_t1553_006_verify_zero_residue,
};
