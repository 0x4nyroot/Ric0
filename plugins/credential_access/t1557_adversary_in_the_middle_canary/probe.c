/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1557 - Adversary-in-the-Middle: ARP & IP Forwarding Posture Probe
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

#if !defined(_WIN32)
static void t1557_audit_arp_table(int *entries_out, int *dup_macs_out, char *dup_mac_out, size_t dup_cap) {
    *entries_out = 0;
    *dup_macs_out = 0;
    if (dup_mac_out && dup_cap > 0) dup_mac_out[0] = '\0';

    FILE *fp = fopen("/proc/net/arp", "r");
    if (!fp) return;

    char seen_macs[64][24];
    int seen_count = 0;
    char line[256];
    bool header = true;

    while (fgets(line, sizeof(line), fp) != NULL) {
        if (header) {
            header = false;
            continue;
        }
        char ip[64] = {0}, hwtype[32] = {0}, flags[32] = {0}, mac[24] = {0};
        if (sscanf(line, "%63s %31s %31s %23s", ip, hwtype, flags, mac) == 4) {
            (*entries_out)++;
            if (strcmp(mac, "00:00:00:00:00:00") == 0 || strcmp(flags, "0x0") == 0) {
                continue;
            }
            bool dup = false;
            for (int i = 0; i < seen_count; i++) {
                if (strcmp(seen_macs[i], mac) == 0) {
                    dup = true;
                    break;
                }
            }
            if (dup) {
                (*dup_macs_out)++;
                if (dup_mac_out && dup_cap > 0 && dup_mac_out[0] == '\0') {
                    snprintf(dup_mac_out, dup_cap, "%s", mac);
                }
            } else if (seen_count < 64) {
                snprintf(seen_macs[seen_count++], sizeof(seen_macs[0]), "%s", mac);
            }
        }
    }
    fclose(fp);
    rico_probe_secure_zero(line, sizeof(line));
}
#endif

static int probe_t1557_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1557_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t ip_router = 0;
    bool router_ok = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
        "IPEnableRouter", &ip_router) == RICO_PROBE_OK);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters");
    const char *verdict = (router_ok && ip_router != 0)
        ? "IP_FORWARDING_ENABLED_VULNERABLE"
        : (reg_st == RICO_PATH_WRITABLE ? "TCPIP_REG_WRITABLE_EXPOSURE" : "AITM_NETWORK_POSTURE_HARDENED");
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1557\","
             "\"ip_enable_router_present\":%s,\"ip_enable_router\":%u,"
             "\"reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             router_ok ? "true" : "false", (unsigned int)ip_router,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1557 Windows AiTM/IP forwarding audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/net/ipv4/ip_forward", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/net/arp", &p2_exists, &p2_blocked);

    int ip_forward = -1, send_redir = -1, accept_redir = -1, rp_filter = -1;
    (void)rico_probe_read_sysctl_int("/proc/sys/net/ipv4/ip_forward", &ip_forward);
    (void)rico_probe_read_sysctl_int("/proc/sys/net/ipv4/conf/all/send_redirects", &send_redir);
    (void)rico_probe_read_sysctl_int("/proc/sys/net/ipv4/conf/all/accept_redirects", &accept_redir);
    (void)rico_probe_read_sysctl_int("/proc/sys/net/ipv4/conf/all/rp_filter", &rp_filter);

    int arp_entries = 0, dup_macs = 0;
    char dup_mac[24] = {0};
    t1557_audit_arp_table(&arp_entries, &dup_macs, dup_mac, sizeof(dup_mac));

    const char *verdict;
    if (dup_macs > 0) {
        verdict = "DUPLICATE_ARP_MAC_SPOOF_INDICATOR";
    } else if (ip_forward == 1 || send_redir == 1 || accept_redir == 1) {
        verdict = "MITM_NETWORK_SYSCTL_PERMISSIVE";
    } else if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "NETWORK_SYSCTL_WRITABLE_EXPOSURE";
    } else {
        verdict = "AITM_NETWORK_POSTURE_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1557\",\"ip_forward\":%d,\"send_redirects\":%d,"
             "\"accept_redirects\":%d,\"rp_filter\":%d,\"arp_entries\":%d,"
             "\"arp_duplicate_macs\":%d,\"duplicate_mac\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             ip_forward, send_redir, accept_redir, rp_filter, arp_entries,
             dup_macs, dup_mac,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1557 AiTM ARP/sysctl audit (ip_forward=%d, dup_macs=%d): %s",
             ip_forward, dup_macs, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1557_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "aitm_arp_forwarding_audit", "t1557-aitm-canary", ctx->telemetry_json);
}

static int probe_t1557_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1557_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1557 = {
    .plugin_id           = "plugin-mitre-t1557-aitm-canary",
    .name                = "Adversary-in-the-Middle: ARP/IP Forwarding Boundary Canary Probe",
    .technique_id        = "T1557",
    .tactic              = "credential_access",
    .description         = "Empirical probe reading IPv4 forwarding/ICMP redirect sysctl values and inspecting /proc/net/arp for duplicate MAC spoofing indicators",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1557_pre_check,
    .execute             = probe_t1557_execute,
    .gather_evidence     = probe_t1557_gather_evidence,
    .cleanup             = probe_t1557_cleanup,
    .verify_zero_residue = probe_t1557_verify_zero_residue,
};
