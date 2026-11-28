/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1580 - Cloud Infrastructure DMI and Hypervisor Discovery Probe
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

static int probe_t1580_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

#if !defined(_WIN32)
static void read_dmi_field(const char *path, char *out, size_t out_cap) {
    if (!path || !out || out_cap == 0) return;
    snprintf(out, out_cap, "unreadable");
    char raw[128];
    size_t len = 0;
    if (rico_probe_read_text_bounded(path, raw, sizeof(raw), &len) == 0 && len > 0) {
        while (len > 0 && (raw[len - 1] == '\n' || raw[len - 1] == '\r' || raw[len - 1] == ' ')) {
            raw[--len] = '\0';
        }
        if (len > 0) {
            rico_probe_sanitize_json_ascii(raw, out, out_cap);
        }
    }
    rico_probe_secure_zero(raw, sizeof(raw));
}
#endif

static int probe_t1580_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1580", RICO_REG_HKLM,
        "HARDWARE\\DESCRIPTION\\System\\BIOS",
        "/sys/class/dmi/id/sys_vendor",
        "/sys/class/dmi/id/product_name");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/sys/class/dmi/id/sys_vendor", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/sys/class/dmi/id/product_name", &p2_exists, &p2_blocked);

    char dmi_vendor[96];
    char dmi_product[96];
    read_dmi_field("/sys/class/dmi/id/sys_vendor", dmi_vendor, sizeof(dmi_vendor));
    read_dmi_field("/sys/class/dmi/id/product_name", dmi_product, sizeof(dmi_product));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1580\",\"dmi_vendor\":\"%s\",\"dmi_product\":\"%s\","
             "\"vendor_status\":\"%s\",\"product_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             dmi_vendor, dmi_product,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1580 DMI/platform posture audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1580_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "cloud_infra_discovery", "t1580-cloudinfra-audit", ctx->telemetry_json);
}

static int probe_t1580_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1580_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1580 = {
    .plugin_id           = "plugin-mitre-t1580-cloud-infra",
    .name                = "Cloud Infrastructure DMI and Hypervisor Discovery Probe",
    .technique_id        = "T1580",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe reading /sys/class/dmi/id/sys_vendor and product_name to fingerprint cloud infrastructure",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1580_pre_check,
    .execute             = probe_t1580_execute,
    .gather_evidence     = probe_t1580_gather_evidence,
    .cleanup             = probe_t1580_cleanup,
    .verify_zero_residue = probe_t1580_verify_zero_residue,
};
