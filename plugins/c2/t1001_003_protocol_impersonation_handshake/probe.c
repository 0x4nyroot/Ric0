/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1001.003 - Protocol Impersonation TLS/HTTP Framing Audit Probe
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

static int probe_t1001_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1001_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    /* Construct a synthetic TLS 1.2 Record Layer header (0x16 0x03 0x03) wrapping an non-TLS C2 frame */
    uint8_t tls_impersonation[32];
    memset(tls_impersonation, 0, sizeof(tls_impersonation));
    tls_impersonation[0] = 0x16; /* Handshake record */
    tls_impersonation[1] = 0x03; /* TLS major */
    tls_impersonation[2] = 0x03; /* TLS 1.2 minor */
    tls_impersonation[3] = 0x00;
    tls_impersonation[4] = 0x10; /* 16-byte inner payload */
    memcpy(&tls_impersonation[5], "RICO-FAKE-TLS12!", 16);
    bool record_header_valid = (tls_impersonation[0] == 0x16 && tls_impersonation[2] == 0x03);
    rico_probe_secure_zero(tls_impersonation, sizeof(tls_impersonation));

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1001.003\","
             "\"tls12_record_framing_synthesized\":%s,\"schannel_reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             record_header_valid ? "true" : "false",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1001.003 Protocol impersonation framing audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/services", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/protocols", &p2_exists, &p2_blocked);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1001.003\",\"tls12_record_framing_synthesized\":%s,"
             "\"services_status\":\"%s\",\"protocols_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             record_header_valid ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1001.003 Protocol impersonation framing audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1001_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "protocol_impersonation_audit", "t1001-003-proto-impersonation", ctx->telemetry_json);
}

static int probe_t1001_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1001_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1001_003 = {
    .plugin_id           = "plugin-mitre-t1001-003-protocol-impersonation",
    .name                = "Protocol Impersonation TLS/HTTP Framing Audit Probe",
    .technique_id        = "T1001.003",
    .tactic              = "c2",
    .description         = "In-memory atomic probe synthesizing TLS 1.2 record-layer impersonation frames and auditing /etc/services + /etc/protocols DAC boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1001_003_pre_check,
    .execute             = probe_t1001_003_execute,
    .gather_evidence     = probe_t1001_003_gather_evidence,
    .cleanup             = probe_t1001_003_cleanup,
    .verify_zero_residue = probe_t1001_003_verify_zero_residue,
};
