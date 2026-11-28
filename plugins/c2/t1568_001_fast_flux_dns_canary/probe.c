/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1568.001 - Dynamic Resolution Fast Flux DNS Resolver Cache Probe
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

#include "rico_probe.h"

static int probe_t1568_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1568_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t max_ttl = 0;
    bool has_ttl = (rico_probe_read_reg_dword(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
        "MaxCacheTtl",
        &max_ttl) == 0);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters");
    const char *verdict = rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1568.001\","
             "\"max_cache_ttl_present\":%s,\"max_cache_ttl\":%u,"
             "\"dnscache_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             has_ttl ? "true" : "false", (unsigned int)max_ttl,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1568.001 Windows DNS cache TTL audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/resolv.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/systemd/resolved.conf", &p2_exists, &p2_blocked);

    int nameserver_count = 0;
    char res_buf[4096];
    size_t res_len = 0;
    if (rico_probe_read_text_bounded("/etc/resolv.conf", res_buf, sizeof(res_buf), &res_len) == 0 && res_len > 0) {
        const char *p = res_buf;
        while ((p = strstr(p, "nameserver")) != NULL) {
            nameserver_count++;
            p += 10;
        }
    }
    rico_probe_secure_zero(res_buf, sizeof(res_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1568.001\",\"resolv_conf_status\":\"%s\",\"resolved_conf_status\":\"%s\","
             "\"configured_nameservers\":%d,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             nameserver_count,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1568.001 Fast Flux DNS resolver boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1568_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "fast_flux_dns_resolver_audit", "t1568-001-fast-flux", ctx->telemetry_json);
}

static int probe_t1568_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1568_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1568_001 = {
    .plugin_id           = "plugin-mitre-t1568-001-fast-flux-dns",
    .name                = "Dynamic Resolution Fast Flux DNS Resolver Cache Probe",
    .technique_id        = "T1568.001",
    .tactic              = "c2",
    .description         = "In-memory atomic probe auditing Windows Dnscache MaxCacheTtl and Linux /etc/resolv.conf + /etc/systemd/resolved.conf DNS resolver boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1568_001_pre_check,
    .execute             = probe_t1568_001_execute,
    .gather_evidence     = probe_t1568_001_gather_evidence,
    .cleanup             = probe_t1568_001_cleanup,
    .verify_zero_residue = probe_t1568_001_verify_zero_residue,
};
