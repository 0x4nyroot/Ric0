/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1562.007 - Disable or Modify Cloud Security Agent Audit Probe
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

static int probe_t1562_007_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1562_007_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1562.007", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\AmazonSSMAgent",
        "/etc/amazon/ssm", "/var/lib/waagent");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/amazon/ssm", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/lib/waagent", &p2_exists, &p2_blocked);

    bool p3_exists = false;
    bool p3_blocked = true;
    rico_probe_path_status_t st3 = rico_probe_audit_path("/etc/google-cloud-ops-agent", &p3_exists, &p3_blocked);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    if (st3 == RICO_PATH_WRITABLE) {
        verdict = "SYSTEM_BOUNDARY_WRITABLE";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1562.007\",\"ssm_status\":\"%s\",\"waagent_status\":\"%s\","
             "\"ops_agent_status\":\"%s\",\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"ops_agent_exists\":%s,"
             "\"ops_agent_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2), rico_probe_path_status_str(st3),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             p3_exists ? "true" : "false", p3_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1562.007 cloud security agent boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1562_007_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "cloud_security_tools_audit", "t1562-007-clouddef-audit", ctx->telemetry_json);
}

static int probe_t1562_007_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1562_007_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1562_007 = {
    .plugin_id           = "plugin-mitre-t1562-007-cloud-defenses",
    .name                = "Disable or Modify Cloud Security Agent Audit Probe",
    .technique_id        = "T1562.007",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing AWS SSM, GCP Ops Agent, and Azure Guest Agent configuration directory write protection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1562_007_pre_check,
    .execute             = probe_t1562_007_execute,
    .gather_evidence     = probe_t1562_007_gather_evidence,
    .cleanup             = probe_t1562_007_cleanup,
    .verify_zero_residue = probe_t1562_007_verify_zero_residue,
};
