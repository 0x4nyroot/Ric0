/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1036.004 - Masquerade Task or Service Unit Canary Probe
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

static int probe_t1036_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static void t1036_004_canary_path(char *buf, size_t cap) {
#if defined(_WIN32)
    const char *tmp = getenv("TEMP");
    snprintf(buf, cap, "%s\\rico_t1036_004_svc.txt", (tmp && tmp[0]) ? tmp : "C:\\Windows\\Temp");
#else
    snprintf(buf, cap, "/tmp/.rico_t1036_004_%ld.service", (long)getpid());
#endif
}

static int probe_t1036_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1036.004\","
             "\"services_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1036.004 Windows service masquerading boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/systemd/system", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/lib/systemd/system", &p2_exists, &p2_blocked);

    int etc_units = 0, etc_writable = 0, lib_units = 0, lib_writable = 0;
    bool exec_present = false;
    (void)rico_probe_scan_dir_directive("/etc/systemd/system", "ExecStart=", &etc_units, &etc_writable, &exec_present, NULL, 0);
    (void)rico_probe_scan_dir_directive("/lib/systemd/system", "ExecStart=", &lib_units, &lib_writable, NULL, NULL, 0);

    char canary_path[256] = {0};
    t1036_004_canary_path(canary_path, sizeof(canary_path));
    bool canary_staged = false;
    (void)rico_probe_stage_canary_file(
        canary_path,
        "[Unit]\nDescription=Rric00 T1036.004 Benign Canary\n[Service]\nExecStart=/bin/true\n",
        &canary_staged);
    rico_probe_remove_canary_file(canary_path);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || etc_writable > 0 || lib_writable > 0)
        ? "SYSTEMD_UNIT_DIR_OR_FILE_WRITABLE"
        : (canary_staged ? "SERVICE_UNIT_BOUNDARIES_HARDENED_CANARY_VERIFIED" : "SERVICE_UNIT_BOUNDARIES_HARDENED");

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1036.004\",\"etc_systemd_units\":%d,\"etc_systemd_writable\":%d,"
             "\"lib_systemd_units\":%d,\"lib_systemd_writable\":%d,\"execstart_observed\":%s,"
             "\"canary_roundtrip\":%s,\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             etc_units, etc_writable, lib_units, lib_writable, exec_present ? "true" : "false",
             canary_staged ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1036.004 systemd unit masquerading audit (etc=%d, lib=%d, writable=%d): %s",
             etc_units, lib_units, etc_writable + lib_writable, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1036_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "masquerade_service_audit", "t1036-004-svc-audit", ctx->telemetry_json);
}

static int probe_t1036_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256] = {0};
    t1036_004_canary_path(canary_path, sizeof(canary_path));
    rico_probe_remove_canary_file(canary_path);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1036_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char canary_path[256] = {0};
    t1036_004_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (stat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        return RICO_PROBE_ERR_FAILED;
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1036_004 = {
    .plugin_id           = "plugin-mitre-t1036-004-masquerade-service",
    .name                = "Masquerade Task or Service Unit Canary Probe",
    .technique_id        = "T1036.004",
    .tactic              = "defense_evasion",
    .description         = "In-situ atomic probe staging a masqueraded systemd service descriptor in /tmp and auditing /etc/systemd/system write denial",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1036_004_pre_check,
    .execute             = probe_t1036_004_execute,
    .gather_evidence     = probe_t1036_004_gather_evidence,
    .cleanup             = probe_t1036_004_cleanup,
    .verify_zero_residue = probe_t1036_004_verify_zero_residue,
};
