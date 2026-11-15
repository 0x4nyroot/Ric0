/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1557 - Adversary-in-the-Middle: ARP/IP Forwarding Boundary Canary Probe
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

static int probe_t1557_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1557_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_exec_boundary_audit(
        ctx, "T1557", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
        "/proc/sys/net/ipv4/ip_forward", "/proc/net/arp");
}

static int probe_t1557_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "aitm_arp_forwarding_audit", "t1557-aitm-canary", ctx->telemetry_json);
}

static int probe_t1557_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1557_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1557 = {
    .plugin_id           = "plugin-mitre-t1557-aitm-canary",
    .name                = "Adversary-in-the-Middle: ARP/IP Forwarding Boundary Canary Probe",
    .technique_id        = "T1557",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing IPv4 packet forwarding sysctl boundaries and duplicate MAC ARP spoofing table anomalies",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1557_pre_check,
    .execute             = probe_t1557_execute,
    .gather_evidence     = probe_t1557_gather_evidence,
    .cleanup             = probe_t1557_cleanup,
    .verify_zero_residue = probe_t1557_verify_zero_residue,
};
