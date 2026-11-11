/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1548.001 - Setuid/Setgid Binary and Linux CapEff Posture Audit Probe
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

#if !defined(_WIN32)
#include <sys/prctl.h>
#endif

#include "rico_probe.h"

static int probe_t1548_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1548_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    bool is_elevated = rico_probe_is_current_user_elevated();
    const char *verdict = is_elevated ? "PRIVILEGE_ELEVATED_TOKEN" : "SUID_AND_CAPEFF_AUDITED";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"token_elevated\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             is_elevated ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Windows process token privilege evaluated: %s", verdict);
    return RICO_PROBE_OK;
#else
    /* Direct kernel capability evaluation via prctl PR_CAPBSET_READ */
    int cap_sys_admin_bound = prctl(23 /* PR_CAPBSET_READ */, 21 /* CAP_SYS_ADMIN */, 0, 0, 0);

    struct stat st_sudo;
    bool sudo_suid = false;
    if (stat("/usr/bin/sudo", &st_sudo) == 0) {
        sudo_suid = ((st_sudo.st_mode & S_ISUID) != 0);
    }
    char capeff_hex[32] = "0000000000000000";
    bool status_readable = false;
    int fd = open("/proc/self/status", O_RDONLY);
    if (fd >= 0) {
        char buf[1024] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n > 0) {
            char *p = strstr(buf, "CapEff:\t");
            if (p) {
                p += 8;
                size_t k = 0;
                while (*p && *p != '\n' && k < sizeof(capeff_hex) - 1) {
                    capeff_hex[k++] = *p++;
                }
                capeff_hex[k] = '\0';
                status_readable = true;
            }
        }
        close(fd);
    }
    const char *verdict = status_readable ? "SUID_AND_CAPEFF_AUDITED" : "PROC_STATUS_RESTRICTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"sudo_suid_bit\":%s,\"cap_sys_admin_bounded\":%d,\"capeff_hex\":\"%s\",\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             sudo_suid ? "true" : "false", cap_sys_admin_bound, capeff_hex, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Setuid and Linux capability posture evaluated: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1548_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "suid_capability_audit", "suid-capeff-audit", ctx->telemetry_json);
}

static int probe_t1548_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1548_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1548_001 = {
    .plugin_id           = "plugin-mitre-t1548-001-suid-audit",
    .name                = "Setuid/Setgid Binary and Linux CapEff Posture Audit Probe",
    .technique_id        = "T1548.001",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe inspecting SUID bits on critical binaries and effective capability bitmasks in /proc/self/status",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1548_001_pre_check,
    .execute             = probe_t1548_001_execute,
    .gather_evidence     = probe_t1548_001_gather_evidence,
    .cleanup             = probe_t1548_001_cleanup,
    .verify_zero_residue = probe_t1548_001_verify_zero_residue,
};
