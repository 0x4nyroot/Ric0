/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1574.008 - Hijack Execution Flow: PATH Interception by Search Order Audit Probe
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
#if !defined(_WIN32)
#include <unistd.h>
#include <sys/stat.h>
#endif

#include "rico_probe.h"

static int probe_t1574_008_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1574_008_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t safe_dll = 1;
    bool safe_ok = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager",
        "SafeDllSearchMode", &safe_dll) == RICO_PROBE_OK);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment");
    const char *verdict = (safe_ok && safe_dll == 0)
        ? "SAFE_DLL_SEARCH_MODE_DISABLED"
        : (reg_st == RICO_PATH_WRITABLE ? "SYSTEM_PATH_REG_WRITABLE" : "PATH_SEARCH_ORDER_HARDENED");
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1574.008\","
             "\"safe_dll_search_mode\":%u,\"reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)safe_dll, rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1574.008 Windows PATH/SafeDllSearchMode audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/login.defs", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/environment", &p2_exists, &p2_blocked);

    const char *login_toks[] = { "ENV_SUPATH", "ENV_PATH" };
    bool env_supath_found = false;
    size_t login_defs_bytes = 0;
    (void)rico_probe_scan_file_tokens("/etc/login.defs", login_toks, 2, &env_supath_found, &login_defs_bytes, NULL, 0);

    const char *unsafe_toks[] = { "PATH=.", ":.", "::" };
    bool unsafe_dot_in_config = false;
    (void)rico_probe_scan_file_tokens("/etc/environment", unsafe_toks, 3, &unsafe_dot_in_config, NULL, NULL, 0);

    /* Walk live PATH entries checking relative `.` entries and writable/world-writable directories */
    int path_entries = 0, writable_path_dirs = 0;
    bool relative_dot_in_path = false;
    char first_writable_dir[160] = {0};
    const char *path_env = getenv("PATH");
    if (path_env) {
        const char *p = path_env;
        while (*p != '\0' && path_entries < 64) {
            const char *sep = strchr(p, ':');
            size_t len = sep ? (size_t)(sep - p) : strlen(p);
            path_entries++;
            if (len == 0 || (len == 1 && p[0] == '.')) {
                relative_dot_in_path = true;
            } else if (len < 384) {
                char seg[385];
                memcpy(seg, p, len);
                seg[len] = '\0';
                struct stat st_dir;
                if (stat(seg, &st_dir) == 0 && S_ISDIR(st_dir.st_mode)) {
                    if (access(seg, W_OK) == 0 || (st_dir.st_mode & S_IWOTH) != 0) {
                        writable_path_dirs++;
                        if (first_writable_dir[0] == '\0') {
                            snprintf(first_writable_dir, sizeof(first_writable_dir), "%.159s", seg);
                        }
                    }
                }
            }
            if (!sep) break;
            p = sep + 1;
        }
    }

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "PATH_POLICY_CONFIG_WRITABLE_EXPOSURE";
    } else if (relative_dot_in_path || unsafe_dot_in_config || writable_path_dirs > 0) {
        verdict = "PATH_HIJACK_WRITABLE_OR_RELATIVE_DIR";
    } else {
        verdict = "PATH_SEARCH_ORDER_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1574.008\",\"login_defs_env_supath\":%s,\"login_defs_bytes\":%zu,"
             "\"live_path_entries\":%d,\"writable_path_dirs\":%d,\"relative_dot_in_path\":%s,"
             "\"first_writable_path_dir\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             env_supath_found ? "true" : "false", login_defs_bytes,
             path_entries, writable_path_dirs, relative_dot_in_path ? "true" : "false",
             first_writable_dir,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1574.008 PATH search order audit (login.defs=%s, path_dirs=%d, writable=%d): %s",
             env_supath_found ? "true" : "false", path_entries, writable_path_dirs, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1574_008_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "path_search_order_audit", "t1574-008-path-search-order", ctx->telemetry_json);
}

static int probe_t1574_008_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1574_008_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1574_008 = {
    .plugin_id           = "plugin-mitre-t1574-008-path-search-order",
    .name                = "Hijack Execution Flow: Path Interception by Search Order Boundary Probe",
    .technique_id        = "T1574.008",
    .tactic              = "privilege_escalation",
    .description         = "Empirical probe verifying /etc/login.defs ENV_SUPATH/ENV_PATH, scanning live $PATH entries for relative/writable directories, and Windows SafeDllSearchMode",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1574_008_pre_check,
    .execute             = probe_t1574_008_execute,
    .gather_evidence     = probe_t1574_008_gather_evidence,
    .cleanup             = probe_t1574_008_cleanup,
    .verify_zero_residue = probe_t1574_008_verify_zero_residue,
};
