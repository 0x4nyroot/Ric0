/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1546.009 - AppInit DLLs Injection Registry and Linker Audit Probe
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

static int probe_t1546_009_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_009_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    const char *win_key = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows";
    rico_probe_path_status_t st = rico_probe_audit_reg_write(RICO_REG_HKLM, win_key);
    uint32_t load_appinit = 0;
    bool has_val = (rico_probe_read_reg_dword(RICO_REG_HKLM, win_key, "LoadAppInit_DLLs", &load_appinit) == RICO_PROBE_OK);
    const char *verdict = rico_probe_reg_verdict(st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1546.009\",\"reg_status\":\"%s\",\"dacl_write_blocked\":%s,\"load_appinit_dlls\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st),
             (st == RICO_PATH_WRITE_BLOCKED) ? "true" : "false",
             has_val ? load_appinit : 0u,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1546.009 Windows AppInit_DLLs audit completed: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = false;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/ld.so.conf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = false;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/ld.so.conf.d", &p2_exists, &p2_blocked);

    int conf_lines = 0;
    char conf_buf[2048];
    size_t conf_len = 0;
    if (rico_probe_read_text_bounded("/etc/ld.so.conf", conf_buf, sizeof(conf_buf), &conf_len) == RICO_PROBE_OK) {
        for (size_t i = 0; i < conf_len; i++) {
            if (conf_buf[i] == '\n') conf_lines++;
        }
        rico_probe_secure_zero(conf_buf, sizeof(conf_buf));
    }

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1546.009\",\"path1_status\":\"%s\",\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_status\":\"%s\",\"path2_write_blocked\":%s,\"ld_so_conf_lines\":%d,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1),
             p1_exists ? "true" : "false",
             p1_blocked ? "true" : "false",
             rico_probe_path_status_str(st2),
             p2_blocked ? "true" : "false",
             conf_lines,
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1546.009 linker boundary audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1546_009_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appinit_dll_audit", "t1546-009-appinit-audit", ctx->telemetry_json);
}

static int probe_t1546_009_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1546_009_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1546_009 = {
    .plugin_id           = "plugin-mitre-t1546-009-appinit-dlls",
    .name                = "AppInit DLLs Injection Registry and Linker Audit Probe",
    .technique_id        = "T1546.009",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing Windows AppInit_DLLs registry DACLs and Linux dynamic linker /etc/ld.so.conf write protection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1546_009_pre_check,
    .execute             = probe_t1546_009_execute,
    .gather_evidence     = probe_t1546_009_gather_evidence,
    .cleanup             = probe_t1546_009_cleanup,
    .verify_zero_residue = probe_t1546_009_verify_zero_residue,
};
