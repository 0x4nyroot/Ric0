/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1553.002 - Subvert Trust Controls Root CA Store Boundary Probe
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

static int probe_t1553_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1553_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1553.002", RICO_REG_HKLM,
        "SOFTWARE\\Microsoft\\SystemCertificates\\ROOT\\Certificates",
        "/etc/ssl/certs/ca-certificates.crt", "/usr/local/share/ca-certificates");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/ssl/certs/ca-certificates.crt", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/local/share/ca-certificates", &p2_exists, &p2_blocked);

    int ca_bundle_pem_blocks = 0;
    char ca_buf[4096];
    size_t ca_len = 0;
    if (rico_probe_read_text_bounded("/etc/ssl/certs/ca-certificates.crt", ca_buf, sizeof(ca_buf), &ca_len) == 0 && ca_len > 0) {
        const char *p = ca_buf;
        while ((p = strstr(p, "BEGIN CERTIFICATE")) != NULL) {
            ca_bundle_pem_blocks++;
            p += 17;
        }
    }
    rico_probe_secure_zero(ca_buf, sizeof(ca_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1553.002\",\"ca_bundle_status\":\"%s\",\"local_ca_dir_status\":\"%s\","
             "\"sampled_pem_blocks\":%d,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             ca_bundle_pem_blocks,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1553.002 Root CA trust store boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1553_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "root_certificate_store_audit", "t1553-002-root-cert", ctx->telemetry_json);
}

static int probe_t1553_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1553_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1553_002 = {
    .plugin_id           = "plugin-mitre-t1553-002-root-cert-store",
    .name                = "Subvert Trust Controls Root CA Store Boundary Probe",
    .technique_id        = "T1553.002",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing Windows SystemCertificates\\ROOT and Linux /etc/ssl/certs/ca-certificates.crt + /usr/local/share/ca-certificates DAC protections",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1553_002_pre_check,
    .execute             = probe_t1553_002_execute,
    .gather_evidence     = probe_t1553_002_gather_evidence,
    .cleanup             = probe_t1553_002_cleanup,
    .verify_zero_residue = probe_t1553_002_verify_zero_residue,
};
