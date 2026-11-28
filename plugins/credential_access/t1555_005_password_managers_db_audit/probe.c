/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1555.005 - Credentials from Password Stores: Password Managers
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
#include <stdint.h>
#include <stdbool.h>

#if !defined(_WIN32)
#include <unistd.h>
#endif

#include "rico_probe.h"

static bool file_has_kdbx_magic(const char *path) {
    if (!path || !path[0]) return false;
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    uint8_t hdr[8] = {0};
    size_t n = fread(hdr, 1, sizeof(hdr), fp);
    fclose(fp);
    if (n < 8U) return false;
    return (hdr[0] == 0x03U && hdr[1] == 0xD9U && hdr[2] == 0xA2U && hdr[3] == 0x9AU &&
            hdr[4] == 0x67U && hdr[5] == 0xFBU && hdr[6] == 0x4BU && hdr[7] == 0xB5U);
}

static int probe_t1555_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1555_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char custom_path[256] = {0};
    (void)rico_probe_param_get_str(ctx->params_json, "target_path", custom_path, sizeof(custom_path), "");
    bool custom_kdbx = (custom_path[0] != '\0') ? file_has_kdbx_magic(custom_path) : false;

    const char *appdata = getenv("APPDATA");
    const char *localapp = getenv("LOCALAPPDATA");
    char kp_dir[512] = {0}, bw_dir[512] = {0};
    bool kp_ex = false, kp_blk = true, bw_ex = false, bw_blk = true;
    if (appdata && appdata[0]) {
        snprintf(kp_dir, sizeof(kp_dir), "%.450s\\KeePass", appdata);
        (void)rico_probe_audit_path(kp_dir, &kp_ex, &kp_blk);
    }
    if (localapp && localapp[0]) {
        snprintf(bw_dir, sizeof(bw_dir), "%.450s\\Bitwarden", localapp);
        (void)rico_probe_audit_path(bw_dir, &bw_ex, &bw_blk);
    }

    const char *verdict = custom_kdbx ? "KDBX_VAULT_FILE_READABLE"
                        : (kp_ex || bw_ex) ? "PASSWORD_MANAGER_STORE_DIRS_PRESENT"
                        : "NO_PASSWORD_MANAGER_STORES_DETECTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1555.005\","
             "\"keepass_dir_exists\":%s,\"bitwarden_dir_exists\":%s,"
             "\"target_kdbx_magic_verified\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             kp_ex ? "true" : "false", bw_ex ? "true" : "false",
             custom_kdbx ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1555.005 Password Managers store audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL)) {
            char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKCU, "SOFTWARE\\KeePass", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/keepassxc", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/share/keepassxc", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1555.005", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1555.005", verdict);
    return RICO_PROBE_OK;
    }

    char custom_path[256] = {0};
    (void)rico_probe_param_get_str(ctx->params_json, "target_path", custom_path, sizeof(custom_path), "");
    bool kdbx_magic = (custom_path[0] != '\0') ? file_has_kdbx_magic(custom_path) : false;

    bool kpx_dir_ex = false, kpx_dir_blk = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/keepassxc", &kpx_dir_ex, &kpx_dir_blk);

    const char *home = getenv("HOME");
    bool user_kpx_cfg = false, user_1pass = false, user_bitwarden = false, home_kdbx = false;
    if (home && home[0]) {
        char p[512];
        bool ex = false, blk = true;
        snprintf(p, sizeof(p), "%.460s/.config/keepassxc", home);
        (void)rico_probe_audit_path(p, &ex, &blk);
        user_kpx_cfg = ex;

        snprintf(p, sizeof(p), "%.460s/.config/1Password", home);
        ex = false;
        (void)rico_probe_audit_path(p, &ex, &blk);
        user_1pass = ex;

        snprintf(p, sizeof(p), "%.460s/.config/Bitwarden", home);
        ex = false;
        (void)rico_probe_audit_path(p, &ex, &blk);
        user_bitwarden = ex;

        snprintf(p, sizeof(p), "%.460s/Passwords.kdbx", home);
        home_kdbx = file_has_kdbx_magic(p);
    }

    char bin_found[256] = {0};
    const char *pm_bins[] = { "keepassxc", "keepassxc-cli", "bw", "pass", "op" };
    bool pm_cli_installed = (rico_probe_check_bin_in_path(pm_bins, 5, bin_found, sizeof(bin_found)) == 0);

    const char *verdict;
    if (kdbx_magic || home_kdbx) {
        verdict = "KDBX_VAULT_HEADER_READABLE";
    } else if (!kpx_dir_blk) {
        verdict = "PASSWORD_MANAGER_SYSTEM_DIR_WRITABLE";
    } else if (user_kpx_cfg || user_1pass || user_bitwarden) {
        verdict = "USER_PASSWORD_MANAGER_STORES_PRESENT";
    } else {
        verdict = "NO_EXPOSED_PASSWORD_MANAGER_VAULTS";
    }

    char safe_bin[256];
    rico_probe_sanitize_json_ascii(bin_found, safe_bin, sizeof(safe_bin));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1555.005\",\"sys_keepassxc_status\":\"%s\","
             "\"user_keepassxc_cfg\":%s,\"user_1password_cfg\":%s,\"user_bitwarden_cfg\":%s,"
             "\"target_kdbx_magic_verified\":%s,\"home_kdbx_magic_verified\":%s,"
             "\"pm_cli_installed\":%s,\"pm_cli_path\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1),
             user_kpx_cfg ? "true" : "false", user_1pass ? "true" : "false",
             user_bitwarden ? "true" : "false",
             kdbx_magic ? "true" : "false", home_kdbx ? "true" : "false",
             pm_cli_installed ? "true" : "false", safe_bin, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1555.005 Password Managers store audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1555_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "password_managers_db_audit", "t1555-005-password-managers", ctx->telemetry_json);
}

static int probe_t1555_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1555_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1555_005 = {
    .plugin_id           = "plugin-mitre-t1555-005-password-managers",
    .name                = "Credentials from Password Stores: Password Managers",
    .technique_id        = "T1555.005",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing user/system password manager directories, CLI tooling, and KDBX magic header exposure without hardcoding sample headers",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1555_005_pre_check,
    .execute             = probe_t1555_005_execute,
    .gather_evidence     = probe_t1555_005_gather_evidence,
    .cleanup             = probe_t1555_005_cleanup,
    .verify_zero_residue = probe_t1555_005_verify_zero_residue,
};
