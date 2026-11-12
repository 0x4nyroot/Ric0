/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1564.004 - NTFS Alternate Data Streams and Extended Attributes Canary Probe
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
#if !defined(_WIN32)
#include <sys/xattr.h>
#endif

#include "rico_probe.h"

#if !defined(_WIN32)
static void probe_t1564_004_canary_path(char *buf, size_t max) {
    snprintf(buf, max, "/tmp/rico_t1564_004_canary_%d.zone", (int)getpid());
}
#else
static void probe_t1564_004_win_paths(char *base, size_t base_cap, char *ads, size_t ads_cap) {
    char tmpdir[MAX_PATH];
    DWORD n = GetTempPathA((DWORD)sizeof(tmpdir), tmpdir);
    if (n == 0 || n >= sizeof(tmpdir)) {
        snprintf(tmpdir, sizeof(tmpdir), ".\\");
    }
    snprintf(base, base_cap, "%srico_t1564_004_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
    snprintf(ads, ads_cap, "%s:Zone.Identifier", base);
}
#endif
static int probe_t1564_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1564_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments");
    char base_path[MAX_PATH];
    char ads_path[MAX_PATH + 32];
    probe_t1564_004_win_paths(base_path, sizeof(base_path), ads_path, sizeof(ads_path));
    DeleteFileA(base_path);

    bool base_staged = false;
    bool ads_supported = false;
    HANDLE hb = CreateFileA(base_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hb != INVALID_HANDLE_VALUE) {
        const char *base_msg = "RRIC00_ADS_BASE\n";
        DWORD bw = 0;
        base_staged = (WriteFile(hb, base_msg, (DWORD)strlen(base_msg), &bw, NULL) != 0);
        CloseHandle(hb);
        if (base_staged) {
            HANDLE ha = CreateFileA(ads_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (ha != INVALID_HANDLE_VALUE) {
                const char *zone_val = "[ZoneTransfer]\r\nZoneId=3\r\n";
                DWORD aw = 0;
                if (WriteFile(ha, zone_val, (DWORD)strlen(zone_val), &aw, NULL) && aw > 0) {
                    ads_supported = true;
                }
                CloseHandle(ha);
            }
        }
    }
    const char *verdict = ads_supported ? "NTFS_ADS_SUPPORTED" : rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1564.004\",\"reg_status\":\"%s\","
             "\"base_staged\":%s,\"ntfs_ads_supported\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             rico_probe_path_status_str(reg_st),
             base_staged ? "true" : "false",
             ads_supported ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1564.004 Windows NTFS ADS canary evaluation: %s", verdict);
    return RICO_PROBE_OK;
#else
    char canary_path[256];
    probe_t1564_004_canary_path(canary_path, sizeof(canary_path));
    rico_probe_remove_canary_file(canary_path);

    bool canary_staged = false;
    bool xattr_write_ok = false;
    bool xattr_roundtrip_ok = false;
    int xattr_err = 0;
    if (rico_probe_stage_canary_file(canary_path, "RRIC00_CANARY_T1564.004_XATTR\n", &canary_staged) == 0 &&
        canary_staged) {
        const char *zone_payload = "[ZoneTransfer]\nZoneId=3\n";
        errno = 0;
        if (setxattr(canary_path, "user.Zone.Identifier", zone_payload, strlen(zone_payload), 0) == 0) {
            xattr_write_ok = true;
            char verify_buf[64];
            memset(verify_buf, 0, sizeof(verify_buf));
            ssize_t rlen = getxattr(canary_path, "user.Zone.Identifier", verify_buf, sizeof(verify_buf) - 1);
            xattr_roundtrip_ok = (rlen > 0 && strstr(verify_buf, "ZoneId=3") != NULL);
            rico_probe_secure_zero(verify_buf, sizeof(verify_buf));
            removexattr(canary_path, "user.Zone.Identifier");
        } else {
            xattr_err = errno;
        }
    }

    const char *verdict = !canary_staged
                              ? "CANARY_STAGE_BLOCKED"
                              : (xattr_roundtrip_ok ? "XATTR_ZONE_STREAM_SUPPORTED" : "XATTR_UNSUPPORTED_OR_BLOCKED");

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1564.004\",\"canary_staged\":%s,\"xattr_write_ok\":%s,"
             "\"xattr_roundtrip_ok\":%s,\"xattr_errno\":%d,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             canary_staged ? "true" : "false",
             xattr_write_ok ? "true" : "false",
             xattr_roundtrip_ok ? "true" : "false",
             xattr_err,
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1564.004 xattr/Zone.Identifier stream audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1564_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ntfs_ads_canary", "t1564-004-ads-canary", ctx->telemetry_json);
}

static int probe_t1564_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if defined(_WIN32)
    char base_path[MAX_PATH];
    char ads_path[MAX_PATH + 32];
    probe_t1564_004_win_paths(base_path, sizeof(base_path), ads_path, sizeof(ads_path));
    (void)ads_path;
    DeleteFileA(base_path);
#else
    char canary_path[256];
    probe_t1564_004_canary_path(canary_path, sizeof(canary_path));
    rico_probe_remove_canary_file(canary_path);
#endif
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1564_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if defined(_WIN32)
    char base_path[MAX_PATH];
    char ads_path[MAX_PATH + 32];
    probe_t1564_004_win_paths(base_path, sizeof(base_path), ads_path, sizeof(ads_path));
    (void)ads_path;
    if (GetFileAttributesA(base_path) != INVALID_FILE_ATTRIBUTES) {
        ctx->system_residue_detected = true;
        DeleteFileA(base_path);
        return RICO_PROBE_ERR_FAILED;
    }
#else
    char canary_path[256];
    probe_t1564_004_canary_path(canary_path, sizeof(canary_path));
    struct stat st;
    if (lstat(canary_path, &st) == 0) {
        ctx->system_residue_detected = true;
        rico_probe_remove_canary_file(canary_path);
        return RICO_PROBE_ERR_FAILED;
    }
#endif
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1564_004 = {
    .plugin_id           = "plugin-mitre-t1564-004-ntfs-ads",
    .name                = "NTFS Alternate Data Streams and Extended Attributes Canary Probe",
    .technique_id        = "T1564.004",
    .tactic              = "defense_evasion",
    .description         = "In-situ atomic probe staging a Zone.Identifier / extended attribute canary file and verifying complete removal",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1564_004_pre_check,
    .execute             = probe_t1564_004_execute,
    .gather_evidence     = probe_t1564_004_gather_evidence,
    .cleanup             = probe_t1564_004_cleanup,
    .verify_zero_residue = probe_t1564_004_verify_zero_residue,
};
