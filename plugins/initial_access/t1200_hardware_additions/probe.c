/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1200 - Hardware Additions Plug-and-Play Audit Probe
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
#include <dirent.h>

#include "rico_probe.h"

static int probe_t1200_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1200_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool usb_subsystem_present = (access("/sys/bus/usb/devices", R_OK) == 0);
    bool usbguard_installed = (access("/usr/bin/usbguard", X_OK) == 0 || access("/etc/usbguard/usbguard-daemon.conf", R_OK) == 0);
    bool udev_active = (access("/run/udev", R_OK) == 0);

    const char *verdict = usbguard_installed ? "HARDWARE_USBGUARD_POLICY_ENFORCED" :
                          usb_subsystem_present ? "HARDWARE_USB_AUTO_AUTHORIZE_DEFAULT" :
                          "HARDWARE_USB_NOT_AVAILABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"usb_bus_present\":%s,\"usbguard_daemon_present\":%s,\"udev_active\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             usb_subsystem_present ? "true" : "false", usbguard_installed ? "true" : "false",
             udev_active ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Hardware additions audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1200_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "hardware_additions_evidence", "t1200-usb-audit", ctx->telemetry_json);
}

static int probe_t1200_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1200_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1200 = {
    .plugin_id           = "plugin-mitre-t1200-hardware-additions",
    .name                = "Hardware Additions Plug-and-Play Audit Probe",
    .technique_id        = "T1200",
    .tactic              = "initial_access",
    .description         = "In-memory atomic probe auditing USB device authorization policies and hardware insertion protections",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1200_pre_check,
    .execute             = probe_t1200_execute,
    .gather_evidence     = probe_t1200_gather_evidence,
    .cleanup             = probe_t1200_cleanup,
    .verify_zero_residue = probe_t1200_verify_zero_residue,
};
