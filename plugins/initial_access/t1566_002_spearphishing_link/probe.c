/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1566.002 - Spearphishing Link Domain Validation Probe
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
#include <stdbool.h>
#include <sys/types.h>
#if !defined(_WIN32)
#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>
#endif

#include "rico_probe.h"

static int probe_t1566_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1566_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char domain[256] = "login.xn--microsft-07a.com";
    if (ctx->params_json) {
        char dom_buf[256] = {0};
        if (rico_probe_param_get_str(ctx->params_json, "test_domain", dom_buf, sizeof(dom_buf), "login.xn--microsft-07a.com") == 0) {
            snprintf(domain, sizeof(domain), "%s", dom_buf);
        }
    }

    bool protective_dns_detected = false;
    char nameservers[256] = {0};

    FILE *f = fopen("/etc/resolv.conf", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "nameserver", 10) == 0) {
                char ns_ip[64] = {0};
                if (sscanf(line, "nameserver %63s", ns_ip) == 1) {
                    if (nameservers[0] != '\0') strncat(nameservers, ",", sizeof(nameservers) - strlen(nameservers) - 1);
                    strncat(nameservers, ns_ip, sizeof(nameservers) - strlen(nameservers) - 1);
                    if (strstr(ns_ip, "9.9.9.9") || strstr(ns_ip, "1.1.1.2") || strstr(ns_ip, "208.67.")) {
                        protective_dns_detected = true;
                    }
                }
            }
        }
        fclose(f);
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    int gai_err = getaddrinfo(domain, NULL, &hints, &res);
    bool sinkholed_or_blocked = false;

    if (gai_err == 0 && res) {
        for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
            if (p->ai_family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)p->ai_addr;
                char ip_str[INET_ADDRSTRLEN] = {0};
                inet_ntop(AF_INET, &sin->sin_addr, ip_str, sizeof(ip_str));
                if (strcmp(ip_str, "0.0.0.0") == 0 || strcmp(ip_str, "127.0.0.1") == 0) {
                    sinkholed_or_blocked = true;
                }
            }
        }
        freeaddrinfo(res);
    } else {
        sinkholed_or_blocked = true;
    }

    const char *verdict = (sinkholed_or_blocked || protective_dns_detected) ?
                          "PROTECTIVE_DNS_FILTERING_ACTIVE" : "PROTECTIVE_DNS_UNFILTERED";

    char safe_domain[512];
    rico_probe_json_escape(domain, strlen(domain), safe_domain, sizeof(safe_domain));

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"domain\":\"%s\",\"protective_dns_configured\":%s,\"nameservers\":\"%s\",\"sinkholed_or_blocked\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             safe_domain, protective_dns_detected ? "true" : "false", nameservers, sinkholed_or_blocked ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Spearphishing domain resolution evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1566_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "spearphishing_link_evidence", "t1566-002-domain-audit", ctx->telemetry_json);
}

static int probe_t1566_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1566_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1566_002 = {
    .plugin_id           = "plugin-mitre-t1566-002-spearphishing-link",
    .name                = "Spearphishing Link Domain Validation Probe",
    .technique_id        = "T1566.002",
    .tactic              = "initial_access",
    .description         = "Audits DNS resolver protective filtering and evaluates punycode/homograph domain resolution",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1566_002_pre_check,
    .execute             = probe_t1566_002_execute,
    .gather_evidence     = probe_t1566_002_gather_evidence,
    .cleanup             = probe_t1566_002_cleanup,
    .verify_zero_residue = probe_t1566_002_verify_zero_residue,
};
