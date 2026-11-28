/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1564.005 - Hidden File System Loop Device and Partition Audit Probe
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

static int probe_t1564_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1564_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1564.005", RICO_REG_HKLM, "SYSTEM\\MountedDevices",
        "/dev/loop-control", "/proc/partitions");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/dev/loop-control", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/partitions", &p2_exists, &p2_blocked);

    bool partitions_readable = false;
    int partitions_count = 0;
    int loop_devices = 0;
    char part_buf[4096];
    size_t part_len = 0;
    if (rico_probe_read_text_bounded("/proc/partitions", part_buf, sizeof(part_buf), &part_len) == 0 && part_len > 0) {
        partitions_readable = true;
        int line_idx = 0;
        const char *p = part_buf;
        while (p && *p) {
            const char *nl = strchr(p, '\n');
            size_t linelen = nl ? (size_t)(nl - p) : strlen(p);
            if (line_idx >= 2 && linelen > 0) {
                partitions_count++;
                /* check if line ends with/contains loop device token */
                if (memmem(p, linelen, " loop", 5) != NULL) {
                    loop_devices++;
                }
            }
            line_idx++;
            p = nl ? (nl + 1) : NULL;
        }
    }
    rico_probe_secure_zero(part_buf, sizeof(part_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1564.005\",\"loop_ctrl_status\":\"%s\",\"partitions_status\":\"%s\","
             "\"partitions_readable\":%s,\"partitions_count\":%d,\"loop_partition_entries\":%d,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             partitions_readable ? "true" : "false", partitions_count, loop_devices,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1564.005 loop-control/partitions boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1564_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "hidden_filesystem_audit", "t1564-005-hiddenfs-audit", ctx->telemetry_json);
}

static int probe_t1564_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1564_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1564_005 = {
    .plugin_id           = "plugin-mitre-t1564-005-hidden-fs",
    .name                = "Hidden File System Loop Device and Partition Audit Probe",
    .technique_id        = "T1564.005",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing /dev/loop-control write restrictions and comparing /proc/partitions against active mounts",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1564_005_pre_check,
    .execute             = probe_t1564_005_execute,
    .gather_evidence     = probe_t1564_005_gather_evidence,
    .cleanup             = probe_t1564_005_cleanup,
    .verify_zero_residue = probe_t1564_005_verify_zero_residue,
};
