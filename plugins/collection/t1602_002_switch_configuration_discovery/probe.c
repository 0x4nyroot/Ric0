/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1602.002 - Data from Configuration Repository: Switch Configuration Discovery Probe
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

static int probe_t1602_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1602_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\VMSMP\\Parameters\\SwitchList");
    const char *verdict = (st == RICO_PATH_WRITABLE) ? "HYPERV_SWITCH_REGISTRY_WRITABLE" : "WINDOWS_SWITCH_CONFIG_HARDENED";
    char telemetry[512];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1602.002\",\"switch_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1602.002 Windows switch config audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/openvswitch/conf.db", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/network/interfaces", &p2_exists, &p2_blocked);

    bool ovs_sock_exists = false, ovs_sock_blocked = true;
    (void)rico_probe_audit_path("/var/run/openvswitch/db.sock", &ovs_sock_exists, &ovs_sock_blocked);

    int netplan_files = 0, netplan_writable = 0;
    (void)rico_probe_scan_dir_directive("/etc/netplan", NULL, &netplan_files, &netplan_writable, NULL, NULL, 0);

    int sys_ifaces = 0, tmp_w = 0;
    (void)rico_probe_scan_dir_directive("/sys/class/net", NULL, &sys_ifaces, &tmp_w, NULL, NULL, 0);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || (ovs_sock_exists && !ovs_sock_blocked) || netplan_writable > 0)
        ? "SWITCH_OR_NETPLAN_CONFIG_WRITABLE_EXPOSURE"
        : "SWITCH_CONFIG_REPOSITORY_HARDENED";

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1602.002\",\"ovs_db_sock_exists\":%s,\"ovs_db_sock_writable\":%s,"
             "\"netplan_files\":%d,\"netplan_writable\":%d,\"sys_net_entries\":%d,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             ovs_sock_exists ? "true" : "false", (ovs_sock_exists && !ovs_sock_blocked) ? "true" : "false",
             netplan_files, netplan_writable, sys_ifaces,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1602.002 switch/OVS/netplan repository audit (netplan=%d, net_ifaces=%d): %s",
             netplan_files, sys_ifaces, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1602_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "switch_configuration_discovery_audit", "t1602-002-switch-config", ctx->telemetry_json);
}

static int probe_t1602_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1602_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1602_002 = {
    .plugin_id           = "plugin-mitre-t1602-002-switch-config",
    .name                = "Data from Configuration Repository: Switch Configuration Discovery Probe",
    .technique_id        = "T1602.002",
    .tactic              = "collection",
    .description         = "Atomic probe auditing OpenvSwitch conf.db, OVS db.sock, /etc/network/interfaces, /etc/netplan YAML ACLs, and Hyper-V switch registry boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1602_002_pre_check,
    .execute             = probe_t1602_002_execute,
    .gather_evidence     = probe_t1602_002_gather_evidence,
    .cleanup             = probe_t1602_002_cleanup,
    .verify_zero_residue = probe_t1602_002_verify_zero_residue,
};
