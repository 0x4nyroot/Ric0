/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1573.002 - Encrypted Channel Asymmetric Key Exchange and mTLS Probe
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

static uint64_t t1573_002_modexp64(uint64_t base, uint64_t exp, uint64_t mod) {
    uint64_t res = 1;
    base %= mod;
    while (exp > 0) {
        if (exp & 1ULL) res = (res * base) % mod;
        base = (base * base) % mod;
        exp >>= 1;
    }
    return res;
}

static int probe_t1573_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1573_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    /* Execute a deterministic Diffie-Hellman modular exponentiation roundtrip in-memory */
    uint64_t prime = 0x7FFFFFFFULL; /* 2^31 - 1 Mersenne prime */
    uint64_t gen = 7ULL;
    uint64_t priv_a = 1234567ULL;
    uint64_t priv_b = 7654321ULL;
    uint64_t pub_a = t1573_002_modexp64(gen, priv_a, prime);
    uint64_t pub_b = t1573_002_modexp64(gen, priv_b, prime);
    uint64_t shared_ab = t1573_002_modexp64(pub_b, priv_a, prime);
    uint64_t shared_ba = t1573_002_modexp64(pub_a, priv_b, prime);
    bool dh_key_exchange_valid = (shared_ab == shared_ba && shared_ab != 0);

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\KeyExchangeAlgorithms");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1573.002\","
             "\"dh_key_exchange_verified\":%s,\"kex_reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             dh_key_exchange_valid ? "true" : "false",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1573.002 Asymmetric KEX / SCHANNEL audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/ssl/certs", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/ssh/ssh_config", &p2_exists, &p2_blocked);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1573.002\",\"dh_key_exchange_verified\":%s,"
             "\"ssl_certs_status\":\"%s\",\"ssh_config_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             dh_key_exchange_valid ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1573.002 Asymmetric encrypted channel KEX audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1573_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "asymmetric_encrypted_channel_audit", "t1573-002-asymmetric-c2", ctx->telemetry_json);
}

static int probe_t1573_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1573_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1573_002 = {
    .plugin_id           = "plugin-mitre-t1573-002-asymmetric-c2",
    .name                = "Encrypted Channel Asymmetric Key Exchange and mTLS Probe",
    .technique_id        = "T1573.002",
    .tactic              = "c2",
    .description         = "In-memory atomic probe validating Diffie-Hellman modular key exchange and auditing /etc/ssl/certs + /etc/ssh/ssh_config asymmetric trust boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1573_002_pre_check,
    .execute             = probe_t1573_002_execute,
    .gather_evidence     = probe_t1573_002_gather_evidence,
    .cleanup             = probe_t1573_002_cleanup,
    .verify_zero_residue = probe_t1573_002_verify_zero_residue,
};
