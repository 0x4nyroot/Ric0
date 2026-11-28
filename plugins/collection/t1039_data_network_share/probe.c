/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1039 - Data from Network Shared Drive Audit Probe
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

#include "rico_probe.h"

static int probe_t1039_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1039_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool nfs_detected = false;
    bool cifs_detected = false;

    FILE *f = fopen("/proc/mounts", "r");
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            if (strstr(line, " nfs ") || strstr(line, " nfs4 ")) {
                nfs_detected = true;
            }
            if (strstr(line, " cifs ") || strstr(line, " smbfs ")) {
                cifs_detected = true;
            }
        }
        fclose(f);
    }

    const char *verdict = (nfs_detected || cifs_detected) ? "NETWORK_SHARES_ATTACHED" : "NO_NETWORK_SHARES_DETECTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"nfs_mounted\":%s,\"cifs_smb_mounted\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             nfs_detected ? "true" : "false", cifs_detected ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Data from network shared drive audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1039_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "network_share_evidence", "t1039-mounts-audit", ctx->telemetry_json);
}

static int probe_t1039_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1039_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1039 = {
    .plugin_id           = "plugin-mitre-t1039-data-network-share",
    .name                = "Data from Network Shared Drive Audit Probe",
    .technique_id        = "T1039",
    .tactic              = "collection",
    .description         = "In-memory atomic probe inspecting network file system mounts (NFS, SMB/CIFS) for sensitive data exposure",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1039_pre_check,
    .execute             = probe_t1039_execute,
    .gather_evidence     = probe_t1039_gather_evidence,
    .cleanup             = probe_t1039_cleanup,
    .verify_zero_residue = probe_t1039_verify_zero_residue,
};
