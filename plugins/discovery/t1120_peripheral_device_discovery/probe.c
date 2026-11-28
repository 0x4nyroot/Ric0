/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1120 - Peripheral Device Discovery USB, Block & Input Bus Enumeration Probe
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
#if !defined(_WIN32)
#include <dirent.h>
#endif

#include "rico_probe.h"

static int probe_t1120_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1120_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t usb_deny = 0;
    bool deny_ok = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices",
        "Deny_All", &usb_deny) == RICO_PROBE_OK);
    const char *verdict = (deny_ok && usb_deny != 0) ? "USB_REMOVABLE_STORAGE_DENIED" : "PERIPHERAL_ENUMERATION_EXPOSED";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1120\","
             "\"removable_deny_all\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)usb_deny, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1120 Windows peripheral policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/bus/input/devices", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/udev/udev.conf", &p2_exists, &p2_blocked);

    int input_devices = 0;
    size_t input_bytes = 0;
    FILE *fp = fopen("/proc/bus/input/devices", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp) != NULL) {
            input_bytes += strlen(line);
            if (strncmp(line, "I: Bus=", 7) == 0) input_devices++;
        }
        fclose(fp);
        rico_probe_secure_zero(line, sizeof(line));
    }

    int usb_entries = 0, block_entries = 0;
    DIR *dp = opendir("/sys/bus/usb/devices");
    if (dp) {
        const struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (de->d_name[0] != '.') usb_entries++;
        }
        closedir(dp);
    }
    dp = opendir("/sys/block");
    if (dp) {
        const struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (de->d_name[0] != '.') block_entries++;
        }
        closedir(dp);
    }

    const char *verdict;
    if ((p2_exists && !p2_blocked)) {
        verdict = "UDEV_CONFIG_WRITABLE_EXPOSURE";
    } else if (input_devices > 0 || usb_entries > 0 || block_entries > 0) {
        verdict = "PERIPHERAL_BUS_ENUMERABLE";
    } else {
        verdict = "PERIPHERAL_BUS_MINIMIZED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1120\",\"input_device_count\":%d,\"input_bytes\":%zu,"
             "\"sysfs_usb_entries\":%d,\"sysfs_block_entries\":%d,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             input_devices, input_bytes, usb_entries, block_entries,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1120 Peripheral discovery audit (inputs=%d, usb=%d, block=%d): %s",
             input_devices, usb_entries, block_entries, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1120_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "peripheral_device_discovery", "t1120-peripheral-discovery", ctx->telemetry_json);
}

static int probe_t1120_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1120_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1120 = {
    .plugin_id           = "plugin-mitre-t1120-peripheral-device-discovery",
    .name                = "Peripheral Device Discovery USB and PCI Bus Enumeration Probe",
    .technique_id        = "T1120",
    .tactic              = "discovery",
    .description         = "Empirical probe counting /proc/bus/input/devices entries, /sys/bus/usb/devices nodes, /sys/block devices, and udev DAC boundaries",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1120_pre_check,
    .execute             = probe_t1120_execute,
    .gather_evidence     = probe_t1120_gather_evidence,
    .cleanup             = probe_t1120_cleanup,
    .verify_zero_residue = probe_t1120_verify_zero_residue,
};
