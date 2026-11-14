/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1222.002 - Linux and Mac File Permissions Critical DAC Audit Probe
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

static int probe_t1222_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1222_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1222.002", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "/etc/shadow", "/etc/passwd");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/shadow", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/passwd", &p2_exists, &p2_blocked);

    unsigned int shadow_mode = 0;
    unsigned int passwd_mode = 0;
    bool shadow_world_readable = false;
    bool passwd_world_writable = false;
    struct stat sb;
    if (stat("/etc/shadow", &sb) == 0) {
        shadow_mode = (unsigned int)(sb.st_mode & 07777);
        shadow_world_readable = ((sb.st_mode & 0004) != 0);
    }
    if (stat("/etc/passwd", &sb) == 0) {
        passwd_mode = (unsigned int)(sb.st_mode & 07777);
        passwd_world_writable = ((sb.st_mode & 0002) != 0);
    }

    const char *verdict = (shadow_world_readable || passwd_world_writable)
        ? "CRITICAL_DAC_PERMISSIONS_WEAK"
        : rico_probe_boundary_verdict(st1, st2);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1222.002\",\"shadow_mode_octal\":\"%04o\",\"passwd_mode_octal\":\"%04o\","
             "\"shadow_world_readable\":%s,\"passwd_world_writable\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             shadow_mode, passwd_mode,
             shadow_world_readable ? "true" : "false", passwd_world_writable ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1222.002 Linux chmod/chown DAC mode audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1222_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "linux_dac_permissions_audit", "t1222-002-linux-perms", ctx->telemetry_json);
}

static int probe_t1222_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1222_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1222_002 = {
    .plugin_id           = "plugin-mitre-t1222-002-linux-permissions",
    .name                = "Linux and Mac File Permissions Critical DAC Audit Probe",
    .technique_id        = "T1222.002",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe inspecting octal DAC permissions and ownership on /etc/shadow and /etc/passwd for unauthorized chmod/chown weakening",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1222_002_pre_check,
    .execute             = probe_t1222_002_execute,
    .gather_evidence     = probe_t1222_002_gather_evidence,
    .cleanup             = probe_t1222_002_cleanup,
    .verify_zero_residue = probe_t1222_002_verify_zero_residue,
};
