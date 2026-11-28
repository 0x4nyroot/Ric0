/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1006 - Direct Volume Access Raw Block Device Audit Probe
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

static int probe_t1006_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1006_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\disk");
    HANDLE hdev = CreateFileA("\\\\.\\PhysicalDrive0", GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, 0, NULL);
    bool raw_disk_read_blocked = (hdev == INVALID_HANDLE_VALUE);
    DWORD dev_err = raw_disk_read_blocked ? GetLastError() : 0;
    if (hdev != INVALID_HANDLE_VALUE) {
        CloseHandle(hdev);
    }
    const char *verdict = raw_disk_read_blocked ? "PHYSICAL_DRIVE_READ_BLOCKED" : "PHYSICAL_DRIVE_READ_PERMITTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1006\",\"reg_status\":\"%s\","
             "\"raw_disk_read_blocked\":%s,\"win32_error\":%lu,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st),
             raw_disk_read_blocked ? "true" : "false",
             (unsigned long)dev_err,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1006 PhysicalDrive0 raw disk audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_wblocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/dev/sda", &p1_exists, &p1_wblocked);
    bool sda_read_blocked = (access("/dev/sda", R_OK) != 0);

    bool p2_exists = false;
    bool p2_wblocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/dev/nvme0n1", &p2_exists, &p2_wblocked);
    bool nvme_read_blocked = (access("/dev/nvme0n1", R_OK) != 0);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    if ((p1_exists && !sda_read_blocked) || (p2_exists && !nvme_read_blocked)) {
        verdict = "RAW_BLOCK_DEVICE_READABLE";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1006\",\"sda_status\":\"%s\",\"nvme_status\":\"%s\","
             "\"sda_exists\":%s,\"sda_read_blocked\":%s,\"sda_write_blocked\":%s,"
             "\"nvme_exists\":%s,\"nvme_read_blocked\":%s,\"nvme_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", sda_read_blocked ? "true" : "false", p1_wblocked ? "true" : "false",
             p2_exists ? "true" : "false", nvme_read_blocked ? "true" : "false", p2_wblocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1006 raw block device read/write boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "direct_volume_access_audit", "t1006-volume-audit", ctx->telemetry_json);
}

static int probe_t1006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1006 = {
    .plugin_id           = "plugin-mitre-t1006-direct-volume",
    .name                = "Direct Volume Access Raw Block Device Audit Probe",
    .technique_id        = "T1006",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe verifying unprivileged read denial on raw disk devices (/dev/sda, /dev/nvme0n1, PhysicalDrive0)",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1006_pre_check,
    .execute             = probe_t1006_execute,
    .gather_evidence     = probe_t1006_gather_evidence,
    .cleanup             = probe_t1006_cleanup,
    .verify_zero_residue = probe_t1006_verify_zero_residue,
};
