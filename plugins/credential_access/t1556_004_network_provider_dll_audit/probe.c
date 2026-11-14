/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1556.004 - Network Provider DLL and NSSwitch Order Boundary Probe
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

static int probe_t1556_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1556_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1556.004", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\NetworkProvider\\Order",
        "/etc/nsswitch.conf", "/etc/ld.so.conf");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/nsswitch.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/ld.so.conf", &p2_exists, &p2_blocked);

    bool passwd_files_present = false;
    char nss_buf[4096];
    size_t nss_len = 0;
    if (rico_probe_read_text_bounded("/etc/nsswitch.conf", nss_buf, sizeof(nss_buf), &nss_len) == 0 && nss_len > 0) {
        char pw_tok[96];
        memset(pw_tok, 0, sizeof(pw_tok));
        if (rico_probe_extract_kv_token(nss_buf, "passwd:", pw_tok, sizeof(pw_tok))) {
            if (strstr(pw_tok, "files") != NULL) passwd_files_present = true;
        }
        rico_probe_secure_zero(pw_tok, sizeof(pw_tok));
    }
    rico_probe_secure_zero(nss_buf, sizeof(nss_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1556.004\",\"nsswitch_status\":\"%s\",\"ld_so_status\":\"%s\","
             "\"nss_passwd_files\":%s,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             passwd_files_present ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1556.004 Network provider / nsswitch boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1556_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "network_provider_boundary_audit", "t1556-004-network-provider", ctx->telemetry_json);
}

static int probe_t1556_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1556_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1556_004 = {
    .plugin_id           = "plugin-mitre-t1556-004-network-provider",
    .name                = "Network Provider DLL and NSSwitch Order Boundary Probe",
    .technique_id        = "T1556.004",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Windows NetworkProvider\\Order registry key and Linux /etc/nsswitch.conf + /etc/ld.so.conf DAC protections",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1556_004_pre_check,
    .execute             = probe_t1556_004_execute,
    .gather_evidence     = probe_t1556_004_gather_evidence,
    .cleanup             = probe_t1556_004_cleanup,
    .verify_zero_residue = probe_t1556_004_verify_zero_residue,
};
