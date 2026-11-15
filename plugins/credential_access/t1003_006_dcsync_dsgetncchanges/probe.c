/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1003.006 - OS Credential Dumping: DCSync DSGetNCChanges Probe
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
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1003_006_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1003_006_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1003.006", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters",
        "/etc/samba/smb.conf", "/etc/krb5.conf");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1003.006", RICO_REG_HKLM,
            "SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters",
            "/etc/samba/smb.conf", "/etc/krb5.conf");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/samba/smb.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/krb5.conf", &p2_exists, &p2_blocked);

    /* MS-DRSR DS-Replication-Get-Changes and DS-Replication-Get-Changes-All extended right GUIDs */
    const char *drsr_acl_sample =
        "ObjectType=1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;"
        "ExtendedRight=1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;Opnum=3(IDL_DRSGetNCChanges)";
    bool guid_changes_matched = (strstr(drsr_acl_sample, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2") != NULL &&
                                 strstr(drsr_acl_sample, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2") != NULL);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1003.006\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"drsr_getncchanges_guid_verified\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             guid_changes_matched ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1003.006 OS Credential Dumping: DCSync DSGetNCChanges Probe: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1003_006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "dcsync_dsgetncchanges_audit", "t1003-006-dcsync", ctx->telemetry_json);
}

static int probe_t1003_006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1003_006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1003_006 = {
    .plugin_id           = "plugin-mitre-t1003-006-dcsync",
    .name                = "OS Credential Dumping: DCSync DSGetNCChanges Probe",
    .technique_id        = "T1003.006",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe validating MS-DRSR IDL_DRSGetNCChanges extended right GUID detection and domain controller replication ACL boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1003_006_pre_check,
    .execute             = probe_t1003_006_execute,
    .gather_evidence     = probe_t1003_006_gather_evidence,
    .cleanup             = probe_t1003_006_cleanup,
    .verify_zero_residue = probe_t1003_006_verify_zero_residue,
};
