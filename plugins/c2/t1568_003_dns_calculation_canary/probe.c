/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1568.003 - Dynamic Resolution: DNS Resolver & Query Audit Probe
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

static int probe_t1568_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1568_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/resolv.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/hosts", &p2_exists, &p2_blocked);

    int nameserver_count = 0;
    char first_ns[64] = {0};
#if !defined(_WIN32)
    FILE *fp = fopen("/etc/resolv.conf", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp) != NULL) {
            const char *p = line;
            while (*p == ' ' || *p == '\t') p++;
            if (strncmp(p, "nameserver", 10) == 0 && (p[10] == ' ' || p[10] == '\t')) {
                nameserver_count++;
                if (first_ns[0] == '\0') {
                    const char *ip = p + 10;
                    while (*ip == ' ' || *ip == '\t') ip++;
                    size_t i = 0;
                    while (ip[i] != '\0' && ip[i] != '\n' && ip[i] != '\r' &&
                           ip[i] != ' ' && ip[i] != '#' && i < sizeof(first_ns) - 1) {
                        first_ns[i] = ip[i];
                        i++;
                    }
                    first_ns[i] = '\0';
                }
            }
        }
        fclose(fp);
    }
#endif

    static const char *const k_dot[] = { "DNSOverTLS=yes", "DNSOverTLS=opportunistic", "DNSSEC=yes" };
    bool dot_or_dnssec = false;
    (void)rico_probe_scan_file_tokens("/etc/systemd/resolved.conf", k_dot, 3, &dot_or_dnssec, NULL, NULL, 0);

    int dns_port = (int)rico_probe_param_get_int(ctx->params_json, "dns_port", 0);
    bool udp_attempted = false, udp_replied = false;
    size_t udp_resp_bytes = 0;
    if (dns_port > 0 && dns_port <= 65535) {
        char dns_host[128] = "127.0.0.1";
        (void)rico_probe_param_get_str(ctx->params_json, "dns_server", dns_host, sizeof(dns_host), "127.0.0.1");
        /* Minimal RFC 1035 DNS query for localhost A IN */
        static const uint8_t k_dns_q[] = {
            0x52, 0x49, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0x00,
            0x00, 0x01, 0x00, 0x01
        };
        uint8_t recv_buf[256];
        memset(recv_buf, 0, sizeof(recv_buf));
        udp_attempted = true;
        (void)rico_probe_udp_exchange(dns_host, dns_port, 1200, k_dns_q, sizeof(k_dns_q),
                                      &udp_replied, recv_buf, sizeof(recv_buf), &udp_resp_bytes);
        rico_probe_secure_zero(recv_buf, sizeof(recv_buf));
        if (!udp_replied) {
            char safe_dns_host[128] = {0};
            rico_probe_sanitize_json_ascii(dns_host, safe_dns_host, sizeof(safe_dns_host));
            char telemetry[768];
            snprintf(telemetry, sizeof(telemetry),
                     "{\"technique_id\":\"T1568.003\",\"dns_udp_attempted\":true,"
                     "\"dns_server\":\"%s\",\"dns_port\":%d,\"target_reachable\":false,"
                     "\"verdict\":\"DNS_SERVER_UNREACHABLE\",\"status\":\"FAILED\"}",
                     safe_dns_host, dns_port);
            rico_probe_set_telemetry(ctx, telemetry);
            snprintf(ctx->message, sizeof(ctx->message), "T1568.003 DNS server %s:%d did not reply", safe_dns_host, dns_port);
            return RICO_PROBE_ERR_FAILED;
        }
    }

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "DNS_RESOLVER_FILE_WRITABLE_WEAKNESS";
    } else if (udp_replied) {
        verdict = "DNS_UDP_QUERY_EXCHANGE_VERIFIED";
    } else if (!dot_or_dnssec && nameserver_count > 0) {
        verdict = "RESOLVER_ACTIVE_NO_DNSSEC_OR_DOT";
    } else {
        verdict = "DNS_CALCULATION_POSTURE_AUDITED";
    }

    char safe_ns[64] = {0};
    rico_probe_sanitize_json_ascii(first_ns, safe_ns, sizeof(safe_ns));
    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1568.003\",\"nameserver_count\":%d,\"primary_nameserver\":\"%s\","
             "\"systemd_resolved_dot_or_dnssec\":%s,\"dns_udp_attempted\":%s,\"dns_udp_replied\":%s,\"dns_resp_bytes\":%zu,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             nameserver_count, safe_ns,
             dot_or_dnssec ? "true" : "false",
             udp_attempted ? "true" : "false", udp_replied ? "true" : "false", udp_resp_bytes,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1568.003 DNS resolver & DoT/DNSSEC audit (nameservers=%d): %s",
             nameserver_count, verdict);
    return RICO_PROBE_OK;
}

static int probe_t1568_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "dns_calculation_c2_canary", "t1568-003-dns-calculation", ctx->telemetry_json);
}

static int probe_t1568_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1568_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1568_003 = {
    .plugin_id           = "plugin-mitre-t1568-003-dns-calculation",
    .name                = "Dynamic Resolution: DNS Calculation Canary Probe",
    .technique_id        = "T1568.003",
    .tactic              = "c2",
    .description         = "Atomic DNS resolver probe auditing /etc/resolv.conf nameservers, /etc/hosts boundaries, systemd-resolved DNSSEC/DoT policy, and optional UDP RFC 1035 resolver reachability",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1568_003_pre_check,
    .execute             = probe_t1568_003_execute,
    .gather_evidence     = probe_t1568_003_gather_evidence,
    .cleanup             = probe_t1568_003_cleanup,
    .verify_zero_residue = probe_t1568_003_verify_zero_residue,
};
