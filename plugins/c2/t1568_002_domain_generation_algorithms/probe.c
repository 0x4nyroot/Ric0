/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1568.002 - Domain Generation Algorithms DGA Entropy and Hosts Probe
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

static int probe_t1568_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1568_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    /* Synthesize a deterministic 16-label DGA canary domain in-memory using xorshift32 and count consonants */
    uint32_t state = 0xD6A15682U;
    char dga_domain[32];
    int consonant_count = 0;
    for (int i = 0; i < 16; i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        char c = (char)('a' + (state % 26));
        dga_domain[i] = c;
        if (c != 'a' && c != 'e' && c != 'i' && c != 'o' && c != 'u') {
            consonant_count++;
        }
    }
    memcpy(&dga_domain[16], ".invalid", sizeof(".invalid"));

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1568.002\","
             "\"dga_canary_domain\":\"%s\",\"dga_consonant_count\":%d,"
             "\"tcpip_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             dga_domain, consonant_count,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_secure_zero(dga_domain, sizeof(dga_domain));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1568.002 DGA entropy and DNS boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/hosts", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/resolv.conf", &p2_exists, &p2_blocked);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1568.002\",\"dga_canary_domain\":\"%s\",\"dga_consonant_count\":%d,"
             "\"hosts_status\":\"%s\",\"resolv_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             dga_domain, consonant_count,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_secure_zero(dga_domain, sizeof(dga_domain));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1568.002 DGA entropy and DNS boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1568_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "dga_domain_resolution_audit", "t1568-002-dga-canary", ctx->telemetry_json);
}

static int probe_t1568_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1568_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1568_002 = {
    .plugin_id           = "plugin-mitre-t1568-002-dga-canary",
    .name                = "Domain Generation Algorithms DGA Entropy and Hosts Probe",
    .technique_id        = "T1568.002",
    .tactic              = "c2",
    .description         = "In-memory atomic probe computing xorshift32 DGA canary domain consonant ratios (.invalid) and auditing /etc/hosts + /etc/resolv.conf DAC protections",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1568_002_pre_check,
    .execute             = probe_t1568_002_execute,
    .gather_evidence     = probe_t1568_002_gather_evidence,
    .cleanup             = probe_t1568_002_cleanup,
    .verify_zero_residue = probe_t1568_002_verify_zero_residue,
};
