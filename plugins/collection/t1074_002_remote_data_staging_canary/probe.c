/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1074.002 - Data Staged: Remote Data Staging Canary Probe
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
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1074_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1074_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/exports", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/samba/smb.conf", &p2_exists, &p2_blocked);

    static const char *const k_nfs_weak[] = { "no_root_squash", "*(rw", "0.0.0.0/0" };
    bool nfs_weak = false;
    (void)rico_probe_scan_file_tokens("/etc/exports", k_nfs_weak, 3, &nfs_weak, NULL, NULL, 0);

    static const char *const k_smb_weak[] = { "guest ok = yes", "public = yes", "read only = no" };
    bool smb_weak = false;
    (void)rico_probe_scan_file_tokens("/etc/samba/smb.conf", k_smb_weak, 3, &smb_weak, NULL, NULL, 0);

    char host[128] = {0};
    int port = 445;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 445);

    bool tcp_attempted = false, tcp_reachable = false;
    if (port_explicit) {
        static const char k_probe[] = "OPTIONS / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        char rbuf[128] = {0};
        size_t rlen = 0;
        tcp_attempted = true;
        (void)rico_probe_tcp_exchange(host, port, 1200, k_probe, strlen(k_probe), &tcp_reachable, rbuf, sizeof(rbuf), &rlen);
        rico_probe_secure_zero(rbuf, sizeof(rbuf));
        if (!tcp_reachable) {
            char safe_host[128] = {0};
            rico_probe_sanitize_json_ascii(host, safe_host, sizeof(safe_host));
            char telemetry[512];
            snprintf(telemetry, sizeof(telemetry),
                     "{\"technique_id\":\"T1074.002\",\"live_probe_attempted\":true,"
                     "\"target_host\":\"%s\",\"target_port\":%d,\"target_reachable\":false,"
                     "\"verdict\":\"REMOTE_STAGING_TARGET_UNREACHABLE\",\"status\":\"FAILED\"}",
                     safe_host, port);
            rico_probe_set_telemetry(ctx, telemetry);
            snprintf(ctx->message, sizeof(ctx->message), "T1074.002 target %s:%d unreachable", safe_host, port);
            return RICO_PROBE_ERR_FAILED;
        }
    }

    const char *verdict;
    if (nfs_weak || smb_weak) {
        verdict = "INSECURE_NFS_OR_SMB_SHARE_EXPORT";
    } else if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "SHARE_EXPORT_CONFIG_WRITABLE";
    } else if (tcp_reachable) {
        verdict = "REMOTE_STAGING_PORT_REACHABLE_SHARES_HARDENED";
    } else {
        verdict = "REMOTE_STAGING_SHARE_BOUNDARIES_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1074.002\",\"nfs_weak_export\":%s,\"smb_weak_share\":%s,"
             "\"live_probe_attempted\":%s,\"target_reachable\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             nfs_weak ? "true" : "false", smb_weak ? "true" : "false",
             tcp_attempted ? "true" : "false", tcp_reachable ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1074.002 remote share staging boundary audit: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1074_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "remote_data_staging_audit", "t1074-002-remote-staging", ctx->telemetry_json);
}

static int probe_t1074_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1074_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1074_002 = {
    .plugin_id           = "plugin-mitre-t1074-002-remote-data-staging",
    .name                = "Data Staged: Remote Data Staging Canary Probe",
    .technique_id        = "T1074.002",
    .tactic              = "collection",
    .description         = "Atomic probe auditing NFS /etc/exports and Samba /etc/samba/smb.conf for insecure guest/no_root_squash shares alongside optional target port reachability",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1074_002_pre_check,
    .execute             = probe_t1074_002_execute,
    .gather_evidence     = probe_t1074_002_gather_evidence,
    .cleanup             = probe_t1074_002_cleanup,
    .verify_zero_residue = probe_t1074_002_verify_zero_residue,
};
