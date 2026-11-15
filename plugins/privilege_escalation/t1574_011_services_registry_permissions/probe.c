/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1574.011 - Hijack Execution Flow: Services Registry Permissions Weakness Probe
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

static int probe_t1574_011_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1574_011_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    static const char *const k_service_keys[] = {
        "SYSTEM\\CurrentControlSet\\Services\\EventLog",
        "SYSTEM\\CurrentControlSet\\Services\\Schedule",
        "SYSTEM\\CurrentControlSet\\Services\\Spooler",
        "SYSTEM\\CurrentControlSet\\Services\\Dhcp",
        "SYSTEM\\CurrentControlSet\\Services\\Dnscache",
        "SYSTEM\\CurrentControlSet\\Services\\LanmanServer",
        "SYSTEM\\CurrentControlSet\\Services\\BFE",
        "SYSTEM\\CurrentControlSet\\Services\\WinRM"
    };

    int checked = 0;
    int writable = 0;
    char first_writable[128] = {0};
    char sample_image_path[256] = {0};

    for (size_t i = 0; i < sizeof(k_service_keys) / sizeof(k_service_keys[0]); i++) {
        rico_probe_path_status_t st = rico_probe_audit_reg_write(RICO_REG_HKLM, k_service_keys[i]);
        if (st != RICO_PATH_MISSING && st != RICO_PATH_AUDIT_ERROR) {
            checked++;
            if (st == RICO_PATH_WRITABLE) {
                writable++;
                if (first_writable[0] == '\0') {
                    rico_probe_sanitize_json_ascii(k_service_keys[i], first_writable, sizeof(first_writable));
                }
            }
            if (sample_image_path[0] == '\0') {
                char raw_img[256] = {0};
                if (rico_probe_read_reg_str(RICO_REG_HKLM, k_service_keys[i], "ImagePath",
                                            raw_img, sizeof(raw_img)) == 0) {
                    rico_probe_sanitize_json_ascii(raw_img, sample_image_path, sizeof(sample_image_path));
                }
            }
        }
    }

    const char *verdict = (writable > 0)
        ? "SERVICE_REGISTRY_KEY_WRITABLE"
        : "SERVICE_REGISTRY_PERMISSIONS_HARDENED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1574.011\","
             "\"service_keys_checked\":%d,\"service_keys_writable\":%d,"
             "\"first_writable_key\":\"%s\",\"sample_image_path\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             checked, writable, first_writable, sample_image_path, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1574.011 Windows Services registry ACL audit (checked=%d, writable=%d): %s",
             checked, writable, verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1574.011 Windows Services registry permissions probe requires a Windows host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1574_011_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "services_registry_permissions_audit", "t1574-011-service-reg-perms", ctx->telemetry_json);
}

static int probe_t1574_011_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1574_011_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1574_011 = {
    .plugin_id           = "plugin-mitre-t1574-011-services-registry-permissions",
    .name                = "Hijack Execution Flow: Services Registry Permissions Weakness Probe",
    .technique_id        = "T1574.011",
    .tactic              = "privilege_escalation",
    .description         = "Windows-only atomic probe auditing HKLM\\SYSTEM\\CurrentControlSet\\Services registry key write ACLs for service ImagePath/FailureCommand hijacking exposure",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1574_011_pre_check,
    .execute             = probe_t1574_011_execute,
    .gather_evidence     = probe_t1574_011_gather_evidence,
    .cleanup             = probe_t1574_011_cleanup,
    .verify_zero_residue = probe_t1574_011_verify_zero_residue,
};
