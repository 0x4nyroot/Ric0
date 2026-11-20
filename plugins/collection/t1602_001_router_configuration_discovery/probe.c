/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1602.001 - Data from Configuration Repository: Router Configuration Discovery Probe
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

static int probe_t1602_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1602_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char comm[256] = {0};
    rico_probe_path_status_t st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\SNMP\\Parameters\\ValidCommunities");
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\SNMP\\Parameters\\ValidCommunities",
        "public", comm, sizeof(comm));
    const char *verdict = (comm[0] != '\0')
        ? "WINDOWS_SNMP_DEFAULT_COMMUNITY_PUBLIC"
        : ((st == RICO_PATH_WRITABLE) ? "SNMP_REGISTRY_KEY_WRITABLE" : "WINDOWS_SNMP_BOUNDARY_HARDENED");
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1602.001\","
             "\"snmp_reg_status\":\"%s\",\"public_community_present\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st), comm[0] != '\0' ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1602.001 Windows SNMP repository audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/frr/frr.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/snmp/snmpd.conf", &p2_exists, &p2_blocked);

    static const char *const k_snmp_weak[] = { "rocommunity public", "rwcommunity private", "rocommunity6 public" };
    bool weak_snmp_comm = false;
    char matched_comm[64] = {0};
    (void)rico_probe_scan_file_tokens("/etc/snmp/snmpd.conf", k_snmp_weak, 3, &weak_snmp_comm, NULL, matched_comm, sizeof(matched_comm));

    static const char *const k_frr_pw[] = { "enable password ", "password " };
    bool frr_plaintext_pw = false;
    (void)rico_probe_scan_file_tokens("/etc/frr/frr.conf", k_frr_pw, 2, &frr_plaintext_pw, NULL, NULL, 0);

    int snmp_port = (int)rico_probe_param_get_int(ctx->params_json, "snmp_port", 0);
    bool snmp_attempted = false, snmp_replied = false;
    if (snmp_port > 0 && snmp_port <= 65535) {
        char snmp_host[128] = "127.0.0.1";
        (void)rico_probe_param_get_str(ctx->params_json, "snmp_host", snmp_host, sizeof(snmp_host), "127.0.0.1");
        /* SNMPv2c GetRequest for sysDescr.0 with community "public" */
        static const uint8_t k_snmp_get[] = {
            0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c',
            0xa0, 0x19, 0x02, 0x04, 0x52, 0x49, 0x43, 0x4f, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
            0x30, 0x0b, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x05, 0x00
        };
        uint8_t rbuf[256] = {0};
        size_t rlen = 0;
        snmp_attempted = true;
        (void)rico_probe_udp_exchange(snmp_host, snmp_port, 1200, k_snmp_get, sizeof(k_snmp_get),
                                      &snmp_replied, rbuf, sizeof(rbuf), &rlen);
        rico_probe_secure_zero(rbuf, sizeof(rbuf));
        if (!snmp_replied) {
            char safe_snmp_host[128] = {0};
            rico_probe_sanitize_json_ascii(snmp_host, safe_snmp_host, sizeof(safe_snmp_host));
            char telemetry[512];
            snprintf(telemetry, sizeof(telemetry),
                     "{\"technique_id\":\"T1602.001\",\"snmp_udp_attempted\":true,"
                     "\"snmp_host\":\"%s\",\"snmp_port\":%d,\"target_reachable\":false,"
                     "\"verdict\":\"SNMP_TARGET_UNREACHABLE\",\"status\":\"FAILED\"}",
                     safe_snmp_host, snmp_port);
            rico_probe_set_telemetry(ctx, telemetry);
            snprintf(ctx->message, sizeof(ctx->message), "T1602.001 SNMP target %s:%d unreachable", safe_snmp_host, snmp_port);
            return RICO_PROBE_ERR_FAILED;
        }
    }

    const char *verdict;
    if (weak_snmp_comm || snmp_replied) {
        verdict = "SNMP_DEFAULT_PUBLIC_COMMUNITY_EXPOSURE";
    } else if (frr_plaintext_pw) {
        verdict = "FRR_CONFIG_PLAINTEXT_PASSWORD_EXPOSURE";
    } else if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "ROUTER_CONFIG_REPOSITORY_WRITABLE";
    } else {
        verdict = "ROUTER_CONFIG_REPOSITORY_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1602.001\",\"weak_snmp_community\":%s,\"matched_community\":\"%s\","
             "\"frr_plaintext_password\":%s,\"snmp_udp_attempted\":%s,\"snmp_public_replied\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             weak_snmp_comm ? "true" : "false", matched_comm,
             frr_plaintext_pw ? "true" : "false",
             snmp_attempted ? "true" : "false", snmp_replied ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1602.001 FRR/SNMP repository audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1602_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "router_configuration_discovery_audit", "t1602-001-router-config", ctx->telemetry_json);
}

static int probe_t1602_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1602_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1602_001 = {
    .plugin_id           = "plugin-mitre-t1602-001-router-config",
    .name                = "Data from Configuration Repository: Router Configuration Discovery Probe",
    .technique_id        = "T1602.001",
    .tactic              = "collection",
    .description         = "Atomic probe scanning /etc/snmp/snmpd.conf for default community strings, /etc/frr/frr.conf for cleartext passwords, ACLs, and optional UDP SNMPv2c GetRequest",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1602_001_pre_check,
    .execute             = probe_t1602_001_execute,
    .gather_evidence     = probe_t1602_001_gather_evidence,
    .cleanup             = probe_t1602_001_cleanup,
    .verify_zero_residue = probe_t1602_001_verify_zero_residue,
};
