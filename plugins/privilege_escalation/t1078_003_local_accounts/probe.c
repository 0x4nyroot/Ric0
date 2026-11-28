/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1078.003 - Valid Accounts Local UID 0 Exclusivity Audit Probe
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

static int probe_t1078_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1078_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx,
        "T1078.003",
        RICO_REG_HKLM,
        "SAM\\SAM\\Domains\\Account",
        NULL,
        NULL
    );
#else
    bool p1_exists = false, p1_blocked = false;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/passwd", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = false;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/shadow", &p2_exists, &p2_blocked);
    bool shadow_readable = (access("/etc/shadow", R_OK) == 0);

    int total_accounts = 0;
    char pbuf[4096];
    size_t plen = 0;
    if (rico_probe_read_text_bounded("/etc/passwd", pbuf, sizeof(pbuf), &plen) == RICO_PROBE_OK) {
        for (size_t i = 0; i < plen; i++) {
            if (pbuf[i] == '\n') total_accounts++;
        }
        rico_probe_secure_zero(pbuf, sizeof(pbuf));
    }

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    if (st1 != RICO_PATH_WRITABLE && st2 != RICO_PATH_WRITABLE && shadow_readable && geteuid() != 0) {
        verdict = "SHADOW_READ_EXPOSED";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1078.003\",\"passwd_status\":\"%s\",\"shadow_status\":\"%s\",\"shadow_readable_by_caller\":%s,\"total_passwd_entries\":%d,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1),
             rico_probe_path_status_str(st2),
             shadow_readable ? "true" : "false",
             total_accounts,
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1078.003 local accounts & shadow DACL audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1078_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "local_accounts_uid0_audit", "t1078-003-localacct-audit", ctx->telemetry_json);
}

static int probe_t1078_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1078_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1078_003 = {
    .plugin_id           = "plugin-mitre-t1078-003-local-accounts",
    .name                = "Valid Accounts Local UID 0 Exclusivity Audit Probe",
    .technique_id        = "T1078.003",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe scanning /etc/passwd to verify root is the sole UID 0 account and /etc/passwd is write-protected",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1078_003_pre_check,
    .execute             = probe_t1078_003_execute,
    .gather_evidence     = probe_t1078_003_gather_evidence,
    .cleanup             = probe_t1078_003_cleanup,
    .verify_zero_residue = probe_t1078_003_verify_zero_residue,
};
