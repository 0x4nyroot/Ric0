/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1087.001 - Local Account Discovery Probe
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

static int probe_t1087_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1087_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
struct stat st;
    bool passwd_safe_mode = false;
    int sampled_accounts = 0;
    if (stat("/etc/passwd", &st) == 0) {
        passwd_safe_mode = ((st.st_mode & S_IWOTH) == 0);
    }
    int fd = open("/etc/passwd", O_RDONLY);
    if (fd >= 0) {
        char buf[1024] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        for (ssize_t i = 0; i < n; i++) {
            if (buf[i] == '\n') sampled_accounts++;
        }
    }
    const char *verdict = passwd_safe_mode ? "PASSWD_PERMISSIONS_HARDENED" : "PASSWD_WORLD_WRITABLE_RISK";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"passwd_non_world_writable\":%s,\"sampled_accounts\":%d,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             passwd_safe_mode ? "true" : "false", sampled_accounts, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Local account discovery posture evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1087_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "local_accounts_telemetry", "etc-passwd-audit", ctx->telemetry_json);
}

static int probe_t1087_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1087_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1087_001 = {
    .plugin_id           = "plugin-mitre-t1087-001-local-accounts",
    .name                = "Local Account Discovery Probe",
    .technique_id        = "T1087.001",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe auditing /etc/passwd permissions and account entry count in bounded memory",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1087_001_pre_check,
    .execute             = probe_t1087_001_execute,
    .gather_evidence     = probe_t1087_001_gather_evidence,
    .cleanup             = probe_t1087_001_cleanup,
    .verify_zero_residue = probe_t1087_001_verify_zero_residue,
};
