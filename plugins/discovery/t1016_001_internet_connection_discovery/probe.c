/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1016.001 - System Network Configuration Discovery: Internet Connection Discovery Probe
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

static int probe_t1016_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1016_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t active_probe = 0;
    rico_probe_path_status_t st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\NlaSvc\\Parameters\\Internet");
    (void)rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\NlaSvc\\Parameters\\Internet",
        "EnableActiveProbing", &active_probe);
    const char *verdict = (st == RICO_PATH_WRITABLE)
        ? "NLASVC_INTERNET_PROBE_REG_WRITABLE"
        : (active_probe ? "WINDOWS_NLA_ACTIVE_PROBING_ENABLED" : "WINDOWS_NLA_CONFIG_HARDENED");
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1016.001\","
             "\"nla_reg_status\":\"%s\",\"enable_active_probing\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st), (unsigned int)active_probe, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1016.001 Windows NLA internet probing audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/net/route", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/resolv.conf", &p2_exists, &p2_blocked);

    int total_routes = 0, default_gw_count = 0;
    char default_iface[32] = {0};
    FILE *fp = fopen("/proc/net/route", "r");
    if (fp) {
        char line[256];
        int lineno = 0;
        while (fgets(line, sizeof(line), fp) != NULL) {
            lineno++;
            if (lineno == 1) continue; /* header */
            char iface[32] = {0}, dest[32] = {0};
            if (sscanf(line, "%31s %31s", iface, dest) == 2) {
                total_routes++;
                if (strcmp(dest, "00000000") == 0) {
                    default_gw_count++;
                    if (default_iface[0] == '\0') {
                        snprintf(default_iface, sizeof(default_iface), "%s", iface);
                    }
                }
            }
        }
        fclose(fp);
    }

    char host[128] = {0};
    int port = 443;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 443);

    char safe_host[128] = {0};
    char safe_path[256] = {0};
    char safe_iface[32] = {0};
    rico_probe_sanitize_json_ascii(host, safe_host, sizeof(safe_host));
    rico_probe_sanitize_json_ascii(default_iface, safe_iface, sizeof(safe_iface));

    bool live_attempted = false, live_reachable = false;
    int http_status = 0;
    if (port_explicit) {
        char path[256] = {0};
        if (rico_probe_resolve_http_path(ctx->params_json, "/", path, sizeof(path)) != RICO_PROBE_OK) {
            snprintf(ctx->message, sizeof(ctx->message), "T1016.001 invalid HTTP target path");
            return RICO_PROBE_ERR_PRECHECK;
        }
        rico_probe_sanitize_json_ascii(path, safe_path, sizeof(safe_path));

        live_attempted = true;
        char req[768];
        snprintf(req, sizeof(req), "HEAD %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n", path, host, port);
        rico_probe_http_response_t resp;
        memset(&resp, 0, sizeof(resp));
        (void)rico_probe_http_exchange(host, port, req, 2, &resp);
        live_reachable = resp.connection_success;
        http_status = resp.http_status;
        rico_probe_secure_zero(&resp, sizeof(resp));
        if (!live_reachable) {
            char telemetry[768];
            snprintf(telemetry, sizeof(telemetry),
                     "{\"technique_id\":\"T1016.001\",\"live_probe_attempted\":true,"
                     "\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"target_reachable\":false,"
                     "\"verdict\":\"TARGET_UNREACHABLE\",\"status\":\"FAILED\"}",
                     safe_host, port, safe_path);
            rico_probe_set_telemetry(ctx, telemetry);
            snprintf(ctx->message, sizeof(ctx->message), "T1016.001 target %s:%d unreachable", safe_host, port);
            return RICO_PROBE_ERR_FAILED;
        }
    }

    const char *verdict;
    if (p2_exists && !p2_blocked) {
        verdict = "RESOLV_CONF_WRITABLE_WEAKNESS";
    } else if (live_reachable && http_status == 404) {
        verdict = "ENDPOINT_NOT_FOUND_404";
    } else if (live_reachable && http_status == 429) {
        verdict = "RATE_LIMITED_429";
    } else if (live_reachable) {
        verdict = "DEFAULT_GATEWAY_AND_HTTP_EGRESS_REACHABLE";
    } else if (default_gw_count > 0) {
        verdict = "DEFAULT_GATEWAY_ROUTE_ACTIVE";
    } else {
        verdict = "NO_DEFAULT_GATEWAY_ROUTE_ISOLATED";
    }

    char telemetry[1408];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1016.001\",\"total_routes\":%d,\"default_gateway_count\":%d,"
             "\"default_gateway_iface\":\"%s\",\"live_probe_attempted\":%s,\"target_host\":\"%s\",\"target_path\":\"%s\",\"target_reachable\":%s,\"http_status\":%d,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             total_routes, default_gw_count, safe_iface,
             live_attempted ? "true" : "false", safe_host, safe_path, live_reachable ? "true" : "false", http_status,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1016.001 routing & internet connectivity audit (routes=%d, default_gw=%d, iface=%s): %s",
             total_routes, default_gw_count, safe_iface[0] ? safe_iface : "none", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1016_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "internet_connection_discovery_audit", "t1016-001-internet-conn", ctx->telemetry_json);
}

static int probe_t1016_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1016_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1016_001 = {
    .plugin_id           = "plugin-mitre-t1016-001-internet-connection",
    .name                = "System Network Configuration Discovery: Internet Connection Discovery Probe",
    .technique_id        = "T1016.001",
    .tactic              = "discovery",
    .description         = "Atomic probe parsing /proc/net/route default gateway tables, Windows NLA active probing registry, /etc/resolv.conf ACLs, and optional target HTTP egress reachability",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1016_001_pre_check,
    .execute             = probe_t1016_001_execute,
    .gather_evidence     = probe_t1016_001_gather_evidence,
    .cleanup             = probe_t1016_001_cleanup,
    .verify_zero_residue = probe_t1016_001_verify_zero_residue,
};
