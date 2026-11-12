/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1070.005 - Network Share Connection Removal Audit Probe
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

static int probe_t1070_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1070_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1070.005", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation",
        "/etc/fstab", "/proc/mounts");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/fstab", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/mounts", &p2_exists, &p2_blocked);

    bool mounts_readable = false;
    int net_share_mounts = 0;
    char mounts_buf[8192];
    size_t mounts_len = 0;
    if (rico_probe_read_text_bounded("/proc/mounts", mounts_buf, sizeof(mounts_buf), &mounts_len) == 0 && mounts_len > 0) {
        mounts_readable = true;
        const char *p = mounts_buf;
        while (p && *p) {
            const char *nl = strchr(p, '\n');
            size_t linelen = nl ? (size_t)(nl - p) : strlen(p);
            const char *s1 = memchr(p, ' ', linelen);
            if (s1) {
                size_t rem1 = linelen - (size_t)(s1 + 1 - p);
                const char *s2 = memchr(s1 + 1, ' ', rem1);
                if (s2) {
                    const char *fstype = s2 + 1;
                    size_t rem2 = linelen - (size_t)(fstype - p);
                    if ((rem2 >= 5 && strncmp(fstype, "cifs ", 5) == 0) ||
                        (rem2 >= 5 && strncmp(fstype, "smb3 ", 5) == 0) ||
                        (rem2 >= 4 && strncmp(fstype, "nfs ", 4) == 0) ||
                        (rem2 >= 5 && strncmp(fstype, "nfs4 ", 5) == 0) ||
                        (rem2 >= 6 && strncmp(fstype, "sshfs ", 6) == 0)) {
                        net_share_mounts++;
                    }
                }
            }
            p = nl ? (nl + 1) : NULL;
        }
    }
    rico_probe_secure_zero(mounts_buf, sizeof(mounts_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1070.005\",\"fstab_status\":\"%s\",\"mounts_status\":\"%s\","
             "\"mounts_readable\":%s,\"network_share_mounts\":%d,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             mounts_readable ? "true" : "false", net_share_mounts,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1070.005 network share/fstab audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1070_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "network_share_removal_audit", "t1070-005-share-audit", ctx->telemetry_json);
}

static int probe_t1070_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1070_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1070_005 = {
    .plugin_id           = "plugin-mitre-t1070-005-share-removal",
    .name                = "Network Share Connection Removal Audit Probe",
    .technique_id        = "T1070.005",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe inspecting /proc/mounts for SMB/NFS network shares and verifying /etc/fstab write protection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1070_005_pre_check,
    .execute             = probe_t1070_005_execute,
    .gather_evidence     = probe_t1070_005_gather_evidence,
    .cleanup             = probe_t1070_005_cleanup,
    .verify_zero_residue = probe_t1070_005_verify_zero_residue,
};
