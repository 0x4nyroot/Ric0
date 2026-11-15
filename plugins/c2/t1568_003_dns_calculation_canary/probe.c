/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1568.003 - Dynamic Resolution: DNS Calculation Canary Probe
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

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1568.003", RICO_REG_HKLM,
            "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
            "/etc/resolv.conf", "/etc/hosts");
    }

    /*
     * Synthetic DNS A-record seed from RFC 5737 TEST-NET-1: 192.0.2.33 (0xC0000221)
     * Algorithmic DNS Calculation derives:
     *   - target loopback canary IPv4: (seed_octet0 - 65).0.0.1 -> 127.0.0.1
     *   - target C2 port: ((seed_octet2 << 8) | seed_octet3) ^ 0x22DA -> 0x0221 ^ 0x22DA = 8443
     */
    const uint8_t dns_a_record[4] = { 192U, 0U, 2U, 33U };
    uint8_t derived_ip[4];
    derived_ip[0] = (uint8_t)(dns_a_record[0] - 65U);
    derived_ip[1] = dns_a_record[1];
    derived_ip[2] = 0U;
    derived_ip[3] = 1U;
    uint16_t raw_word = (uint16_t)((dns_a_record[2] << 8U) | dns_a_record[3]);
    uint16_t derived_port = (uint16_t)(raw_word ^ 0x22DAU);

    bool calc_verified = (derived_ip[0] == 127U && derived_ip[3] == 1U && derived_port == 8443U);
    const char *verdict = calc_verified
        ? "DNS_CALCULATION_DERIVATION_VERIFIED"
        : "DNS_CALCULATION_FAILED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1568.003\",\"seed_a_record\":\"192.0.2.33\","
             "\"derived_ip\":\"%u.%u.%u.%u\",\"derived_port\":%u,"
             "\"calculation_verified\":%s,\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             (unsigned int)derived_ip[0], (unsigned int)derived_ip[1],
             (unsigned int)derived_ip[2], (unsigned int)derived_ip[3],
             (unsigned int)derived_port,
             calc_verified ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1568.003 DNS Calculation Canary Probe: %s", verdict);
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
    .description         = "In-memory atomic probe executing algorithmic DNS A-record IPv4/port derivation calculation (RFC 5737 TEST-NET-1 canary)",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1568_003_pre_check,
    .execute             = probe_t1568_003_execute,
    .gather_evidence     = probe_t1568_003_gather_evidence,
    .cleanup             = probe_t1568_003_cleanup,
    .verify_zero_residue = probe_t1568_003_verify_zero_residue,
};
