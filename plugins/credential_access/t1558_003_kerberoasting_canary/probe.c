/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1558.003 - Kerberos SPN Encryption Downgrade and Keytab Protection Audit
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

#include "rico_probe.h"

static int probe_t1558_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1558_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
bool keytab_protected = (access("/etc/krb5.keytab", R_OK) != 0);
    bool rc4_configured = false;
    int fd = open("/etc/krb5.conf", O_RDONLY);
    if (fd >= 0) {
        char buf[1024] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0 && strstr(buf, "arcfour-hmac") != NULL) {
            rc4_configured = true;
        }
    }
    const char *verdict = (keytab_protected && !rc4_configured) ? "KERBEROS_AES_ONLY_HARDENED" : "KERBEROS_KEYTAB_OR_RC4_RISK";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"keytab_unprivileged_blocked\":%s,\"weak_rc4_enabled\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             keytab_protected ? "true" : "false", rc4_configured ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Kerberos SPN encryption and keytab policy evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1558_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "kerberos_spn_policy_audit", "krb5-keytab-rc4-audit", ctx->telemetry_json);
}

static int probe_t1558_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1558_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1558_003 = {
    .plugin_id           = "plugin-mitre-t1558-003-kerberoast-canary",
    .name                = "Kerberos SPN Encryption Downgrade and Keytab Protection Audit",
    .technique_id        = "T1558.003",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing /etc/krb5.keytab access restrictions and weak RC4 encryption policy",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1558_003_pre_check,
    .execute             = probe_t1558_003_execute,
    .gather_evidence     = probe_t1558_003_gather_evidence,
    .cleanup             = probe_t1558_003_cleanup,
    .verify_zero_residue = probe_t1558_003_verify_zero_residue,
};
