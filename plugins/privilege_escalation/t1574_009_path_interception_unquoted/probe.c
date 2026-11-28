/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1574.009 - Hijack Execution Flow: Path Interception by Unquoted Service Paths Probe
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

static int probe_t1574_009_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1574_009_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    HKEY hServices = NULL;
    int scanned = 0, unquoted = 0;
    char first_unquoted[128] = {0};
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services", 0, KEY_ENUMERATE_SUB_KEYS, &hServices) == ERROR_SUCCESS) {
        char sub[128];
        for (DWORD idx = 0; idx < 256; idx++) {
            DWORD sub_len = sizeof(sub);
            if (RegEnumKeyExA(hServices, idx, sub, &sub_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
            char full[256];
            snprintf(full, sizeof(full), "SYSTEM\\CurrentControlSet\\Services\\%s", sub);
            char img[256] = {0};
            if (rico_probe_read_reg_str(RICO_REG_HKLM, full, "ImagePath", img, sizeof(img)) == RICO_PROBE_OK && img[0] != '\0') {
                scanned++;
                if (img[0] != '"' && strcasestr(img, "\\Program Files") != NULL && strcasestr(img, ".exe") != NULL) {
                    unquoted++;
                    if (first_unquoted[0] == '\0') snprintf(first_unquoted, sizeof(first_unquoted), "%s", sub);
                }
            }
        }
        RegCloseKey(hServices);
    }
    char safe_unquoted[128] = {0};
    rico_probe_sanitize_json_ascii(first_unquoted, safe_unquoted, sizeof(safe_unquoted));
    const char *verdict = (unquoted > 0) ? "UNQUOTED_SERVICE_IMAGE_PATH_DETECTED" : "SERVICE_IMAGE_PATHS_QUOTED";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1574.009\","
             "\"services_scanned\":%d,\"unquoted_count\":%d,\"first_unquoted_service\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             scanned, unquoted, safe_unquoted, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1574.009 Windows unquoted service path audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/systemd/system", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/lib/systemd/system", &p2_exists, &p2_blocked);

    int sys_units = 0, sys_writable = 0, usr_units = 0, usr_writable = 0;
    bool exec_found = false;
    char matched_unit[128] = {0};
    (void)rico_probe_scan_dir_directive("/etc/systemd/system", "ExecStart=", &sys_units, &sys_writable, &exec_found, matched_unit, sizeof(matched_unit));
    (void)rico_probe_scan_dir_directive("/usr/lib/systemd/system", "ExecStart=", &usr_units, &usr_writable, NULL, NULL, 0);

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || sys_writable > 0 || usr_writable > 0) {
        verdict = "SERVICE_UNIT_FILE_WRITABLE_EXPOSURE";
    } else {
        verdict = "SERVICE_EXEC_PATHS_BOUNDARY_INTACT";
    }

    char safe_unit[128] = {0};
    rico_probe_sanitize_json_ascii(matched_unit, safe_unit, sizeof(safe_unit));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1574.009\",\"etc_systemd_units\":%d,\"etc_systemd_writable\":%d,"
             "\"usr_systemd_units\":%d,\"usr_systemd_writable\":%d,\"execstart_directive_found\":%s,"
             "\"sample_unit\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             sys_units, sys_writable, usr_units, usr_writable,
             exec_found ? "true" : "false", safe_unit,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1574.009 Service unit/path audit (etc_units=%d, usr_units=%d, writable=%d): %s",
             sys_units, usr_units, sys_writable + usr_writable, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1574_009_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "unquoted_path_audit", "t1574-009-unquoted-path", ctx->telemetry_json);
}

static int probe_t1574_009_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1574_009_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1574_009 = {
    .plugin_id           = "plugin-mitre-t1574-009-path-interception-unquoted",
    .name                = "Hijack Execution Flow: Path Interception by Unquoted Path Boundary Probe",
    .technique_id        = "T1574.009",
    .tactic              = "privilege_escalation",
    .description         = "Empirical probe scanning systemd unit ExecStart definitions on Linux and enumerating Windows Services ImagePath quoting via Win32 Registry",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1574_009_pre_check,
    .execute             = probe_t1574_009_execute,
    .gather_evidence     = probe_t1574_009_gather_evidence,
    .cleanup             = probe_t1574_009_cleanup,
    .verify_zero_residue = probe_t1574_009_verify_zero_residue,
};
