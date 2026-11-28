/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1547.012 - Print Spooler Processor and CUPS Filter Audit Probe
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

static int probe_t1547_012_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1547_012_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t restrict_driver = 0;
    (void)rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint",
        "RestrictDriverInstallationToAdministrators", &restrict_driver);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Print\\Environments");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1547.012\","
             "\"restrict_driver_admin\":%u,\"print_env_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)restrict_driver, rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1547.012 Windows Print Environments audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/cups/cupsd.conf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/lib/cups/filter", &p2_exists, &p2_blocked);

    static const char *const k_cups[] = { "BrowseRemoteProtocols", "Listen 0.0.0.0", "Port 631" };
    bool cups_net_exposed = false;
    (void)rico_probe_scan_file_tokens("/etc/cups/cupsd.conf", k_cups, 3, &cups_net_exposed, NULL, NULL, 0);

    int filters = 0, filters_writable = 0;
    (void)rico_probe_scan_dir_directive("/usr/lib/cups/filter", NULL, &filters, &filters_writable, NULL, NULL, 0);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || filters_writable > 0)
        ? "CUPS_FILTER_OR_CONFIG_WRITABLE"
        : (cups_net_exposed ? "CUPS_REMOTE_LISTENER_CONFIGURED" : "PRINT_PROCESSOR_BOUNDARIES_HARDENED");

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1547.012\",\"cups_filters_scanned\":%d,\"cups_filters_writable\":%d,"
             "\"cups_network_listener_or_browse\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             filters, filters_writable, cups_net_exposed ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1547.012 CUPS filter & print config audit (filters=%d, writable=%d): %s",
             filters, filters_writable, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1547_012_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "print_processor_audit", "t1547-012-print-audit", ctx->telemetry_json);
}

static int probe_t1547_012_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1547_012_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1547_012 = {
    .plugin_id           = "plugin-mitre-t1547-012-print-processors",
    .name                = "Print Spooler Processor and CUPS Filter Audit Probe",
    .technique_id        = "T1547.012",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing Windows Print Environments registry DACLs and Linux CUPS filter directory permissions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1547_012_pre_check,
    .execute             = probe_t1547_012_execute,
    .gather_evidence     = probe_t1547_012_gather_evidence,
    .cleanup             = probe_t1547_012_cleanup,
    .verify_zero_residue = probe_t1547_012_verify_zero_residue,
};
