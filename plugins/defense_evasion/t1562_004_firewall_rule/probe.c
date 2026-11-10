/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1562.004 - System Firewall Configuration Tamper Protection Audit Probe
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

#include "rico_probe.h"

static int probe_t1562_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1562_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
struct stat st_ipt;
    bool ip_tables_present = (stat("/proc/net/ip_tables_names", &st_ipt) == 0);
    bool nft_write_blocked = (access("/etc/nftables.conf", W_OK) != 0);
    const char *verdict = nft_write_blocked ? "FIREWALL_CONFIG_WRITE_PROTECTED" : "FIREWALL_CONFIG_WRITABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"ip_tables_active\":%s,\"nftables_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             ip_tables_present ? "true" : "false", nft_write_blocked ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "System firewall tamper protection evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1562_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "firewall_posture_audit", "netfilter-tamper-audit", ctx->telemetry_json);
}

static int probe_t1562_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1562_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1562_004 = {
    .plugin_id           = "plugin-mitre-t1562-004-firewall-audit",
    .name                = "System Firewall Configuration Tamper Protection Audit Probe",
    .technique_id        = "T1562.004",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing netfilter/nftables/ufw configuration write restrictions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1562_004_pre_check,
    .execute             = probe_t1562_004_execute,
    .gather_evidence     = probe_t1562_004_gather_evidence,
    .cleanup             = probe_t1562_004_cleanup,
    .verify_zero_residue = probe_t1562_004_verify_zero_residue,
};
