/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1016.002 - System Network Configuration Discovery: Wi-Fi Discovery Probe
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

static int probe_t1016_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1016_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\WlanSvc\\Interfaces");
    const char *verdict = (st == RICO_PATH_WRITABLE) ? "WLANSVC_REGISTRY_WRITABLE" : "WLANSVC_BOUNDARY_HARDENED";
    char telemetry[512];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1016.002\",\"wlansvc_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1016.002 Windows WlanSvc boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/net/wireless", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/NetworkManager/system-connections", &p2_exists, &p2_blocked);

    int wifi_ifaces = 0;
    char first_wlan[32] = {0};
    FILE *fp = fopen("/proc/net/wireless", "r");
    if (fp) {
        char line[256];
        int lineno = 0;
        while (fgets(line, sizeof(line), fp) != NULL) {
            lineno++;
            if (lineno <= 2) continue; /* two header lines */
            const char *p = line;
            while (*p == ' ' || *p == '\t') p++;
            const char *colon = strchr(p, ':');
            if (colon && colon > p) {
                wifi_ifaces++;
                if (first_wlan[0] == '\0') {
                    size_t len = (size_t)(colon - p);
                    if (len >= sizeof(first_wlan)) len = sizeof(first_wlan) - 1;
                    memcpy(first_wlan, p, len);
                    first_wlan[len] = '\0';
                }
            }
        }
        fclose(fp);
    }

    int nm_profiles = 0, nm_writable = 0;
    bool nm_psk_readable = false;
    (void)rico_probe_scan_dir_directive("/etc/NetworkManager/system-connections", "psk=",
                                        &nm_profiles, &nm_writable, &nm_psk_readable, NULL, 0);

    bool wpa_conf_readable = false;
    {
        bool dummy = false;
        (void)rico_probe_scan_file_tokens("/etc/wpa_supplicant/wpa_supplicant.conf",
                                          (const char *const[]){"psk="}, 1, &wpa_conf_readable, NULL, NULL, 0);
        (void)dummy;
    }

    const char *verdict;
    if (nm_psk_readable || wpa_conf_readable || nm_writable > 0 || (p2_exists && !p2_blocked)) {
        verdict = "WIFI_PROFILE_OR_PSK_EXPOSURE";
    } else if (wifi_ifaces > 0) {
        verdict = "WIFI_INTERFACE_ACTIVE_PROFILES_PROTECTED";
    } else {
        verdict = "NO_WIFI_INTERFACE_PROFILES_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1016.002\",\"wifi_interfaces_count\":%d,\"first_wifi_iface\":\"%s\","
             "\"nm_profiles_readable\":%d,\"nm_profiles_writable\":%d,"
             "\"nm_plaintext_psk_readable\":%s,\"wpa_supplicant_psk_readable\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             wifi_ifaces, first_wlan, nm_profiles, nm_writable,
             nm_psk_readable ? "true" : "false", wpa_conf_readable ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1016.002 Wi-Fi interface & PSK profile audit (ifaces=%d, nm_profiles=%d): %s",
             wifi_ifaces, nm_profiles, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1016_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "wifi_discovery_boundary_audit", "t1016-002-wifi-discovery", ctx->telemetry_json);
}

static int probe_t1016_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1016_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1016_002 = {
    .plugin_id           = "plugin-mitre-t1016-002-wifi-discovery",
    .name                = "System Network Configuration Discovery: Wi-Fi Discovery Probe",
    .technique_id        = "T1016.002",
    .tactic              = "discovery",
    .description         = "Atomic probe enumerating /proc/net/wireless interfaces and auditing NetworkManager/wpa_supplicant profile permissions for unprivileged PSK leakage",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1016_002_pre_check,
    .execute             = probe_t1016_002_execute,
    .gather_evidence     = probe_t1016_002_gather_evidence,
    .cleanup             = probe_t1016_002_cleanup,
    .verify_zero_residue = probe_t1016_002_verify_zero_residue,
};
