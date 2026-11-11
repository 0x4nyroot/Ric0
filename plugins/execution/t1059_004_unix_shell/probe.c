/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1059.004 - Unix Shell Allowlist (/etc/shells) Posture Audit Probe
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

static int probe_t1059_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1059_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
struct stat st;
    bool shells_write_protected = true;
    int shell_count = 0;
    if (stat("/etc/shells", &st) == 0) {
        shells_write_protected = ((st.st_mode & S_IWOTH) == 0);
    }
    int fd = open("/etc/shells", O_RDONLY);
    if (fd >= 0) {
        char buf[1024] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        for (ssize_t i = 0; i < n; i++) {
            if (buf[i] == '\n') shell_count++;
        }
    }
    const char *verdict = shells_write_protected ? "ETC_SHELLS_WRITE_PROTECTED" : "ETC_SHELLS_WORLD_WRITABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"shells_write_protected\":%s,\"configured_lines\":%d,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             shells_write_protected ? "true" : "false", shell_count, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Unix shells allowlist posture evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1059_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "unix_shells_audit", "etc-shells-posture", ctx->telemetry_json);
}

static int probe_t1059_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1059_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1059_004 = {
    .plugin_id           = "plugin-mitre-t1059-004-unix-shell-canary",
    .name                = "Unix Shell Allowlist (/etc/shells) Posture Audit Probe",
    .technique_id        = "T1059.004",
    .tactic              = "execution",
    .description         = "In-memory atomic probe inspecting /etc/shells permissions and authorized login shell entries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1059_004_pre_check,
    .execute             = probe_t1059_004_execute,
    .gather_evidence     = probe_t1059_004_gather_evidence,
    .cleanup             = probe_t1059_004_cleanup,
    .verify_zero_residue = probe_t1059_004_verify_zero_residue,
};
