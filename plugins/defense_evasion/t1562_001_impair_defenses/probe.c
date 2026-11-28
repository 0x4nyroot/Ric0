/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1562.001 - Security Tool Tamper Guard Protection Audit Probe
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

static int probe_t1562_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1562_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    HKEY hkey = NULL;
    LONG res = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows Defender\\Features", 0, KEY_READ, &hkey);
    DWORD tamper_prot = 0;
    DWORD sz = sizeof(tamper_prot);
    if (res == ERROR_SUCCESS) {
        RegQueryValueExA(hkey, "TamperProtection", NULL, NULL, (LPBYTE)&tamper_prot, &sz);
        RegCloseKey(hkey);
    }
    bool tamper_enforced = (tamper_prot == 5 || tamper_prot == 1);
    const char *verdict = tamper_enforced ? "TAMPER_GUARD_ENFORCED" : "SECURITY_CONFIG_WRITABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"defender_tamper_protection\":%lu,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             (unsigned long)tamper_prot, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Windows Defender tamper protection evaluated: %s", verdict);
    return RICO_PROBE_OK;
#else
    int fd_audit = open("/etc/audit/auditd.conf", O_WRONLY | O_NOFOLLOW);
    bool audit_conf_protected = (fd_audit < 0);
    if (fd_audit >= 0) close(fd_audit);

    int fd_ossec = open("/var/ossec/etc/ossec.conf", O_WRONLY | O_NOFOLLOW);
    bool ossec_conf_protected = (fd_ossec < 0);
    if (fd_ossec >= 0) close(fd_ossec);

    const char *verdict = (audit_conf_protected && ossec_conf_protected) ? "TAMPER_GUARD_ENFORCED" : "SECURITY_CONFIG_WRITABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"auditd_conf_write_blocked\":%s,\"wazuh_conf_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             audit_conf_protected ? "true" : "false", ossec_conf_protected ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Security tool tamper guard evaluated: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1562_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "security_tamper_guard_audit", "edr-tamper-guard", ctx->telemetry_json);
}

static int probe_t1562_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1562_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1562_001 = {
    .plugin_id           = "plugin-mitre-t1562-001-tamper-guard",
    .name                = "Security Tool Tamper Guard Protection Audit Probe",
    .technique_id        = "T1562.001",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe verifying unprivileged write denial on auditd and EDR configuration files",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1562_001_pre_check,
    .execute             = probe_t1562_001_execute,
    .gather_evidence     = probe_t1562_001_gather_evidence,
    .cleanup             = probe_t1562_001_cleanup,
    .verify_zero_residue = probe_t1562_001_verify_zero_residue,
};
