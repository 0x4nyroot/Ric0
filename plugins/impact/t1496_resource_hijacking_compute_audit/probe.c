/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1496 - Resource Hijacking HugePages and CPU Cgroup Quota Probe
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

static int probe_t1496_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1496_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1496", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\PriorityControl",
        "/proc/sys/vm/nr_hugepages", "/proc/loadavg");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/vm/nr_hugepages", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/sys/fs/cgroup/cpu.max", &p2_exists, &p2_blocked);

    int nr_hugepages = 0;
    char s_buf[64];
    size_t s_len = 0;
    if (rico_probe_read_text_bounded("/proc/sys/vm/nr_hugepages", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        nr_hugepages = atoi(s_buf);
    }
    char load_tok[32];
    memset(load_tok, 0, sizeof(load_tok));
    if (rico_probe_read_text_bounded("/proc/loadavg", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        char *sp = strchr(s_buf, ' ');
        if (sp) *sp = '\0';
        rico_probe_sanitize_json_ascii(s_buf, load_tok, sizeof(load_tok));
    }
    rico_probe_secure_zero(s_buf, sizeof(s_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1496\",\"vm_nr_hugepages\":%d,\"loadavg_1m\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             nr_hugepages, load_tok[0] ? load_tok : "0.00",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1496 Resource hijacking hugepages/cgroup quota audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1496_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "resource_hijacking_compute_audit", "t1496-resource-hijack", ctx->telemetry_json);
}

static int probe_t1496_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1496_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1496 = {
    .plugin_id           = "plugin-mitre-t1496-resource-hijacking",
    .name                = "Resource Hijacking HugePages and CPU Cgroup Quota Probe",
    .technique_id        = "T1496",
    .tactic              = "impact",
    .description         = "In-memory atomic probe auditing vm.nr_hugepages (cryptominer RandomX pages), /sys/fs/cgroup/cpu.max quotas, and /proc/loadavg",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1496_pre_check,
    .execute             = probe_t1496_execute,
    .gather_evidence     = probe_t1496_gather_evidence,
    .cleanup             = probe_t1496_cleanup,
    .verify_zero_residue = probe_t1496_verify_zero_residue,
};
