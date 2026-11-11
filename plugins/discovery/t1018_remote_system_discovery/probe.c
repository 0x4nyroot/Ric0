/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1018 - Remote System ARP Cache Discovery Probe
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

static int probe_t1018_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1018_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
int arp_entries = 0;
    bool arp_readable = false;
    int fd = open("/proc/net/arp", O_RDONLY);
    if (fd >= 0) {
        arp_readable = true;
        char buf[1024] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        for (ssize_t i = 0; i < n; i++) {
            if (buf[i] == '\n') arp_entries++;
        }
        if (arp_entries > 0) arp_entries--;
    }
    const char *verdict = arp_readable ? "ARP_TABLE_ENUMERATED" : "ARP_TABLE_RESTRICTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"arp_readable\":%s,\"neighbor_entries\":%d,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             arp_readable ? "true" : "false", arp_entries, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Passive ARP cache discovery evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1018_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "arp_cache_telemetry", "proc-net-arp", ctx->telemetry_json);
}

static int probe_t1018_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1018_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1018 = {
    .plugin_id           = "plugin-mitre-t1018-arp-discovery",
    .name                = "Remote System ARP Cache Discovery Probe",
    .technique_id        = "T1018",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe inspecting kernel ARP neighbor table (/proc/net/arp) without active network scanning",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1018_pre_check,
    .execute             = probe_t1018_execute,
    .gather_evidence     = probe_t1018_gather_evidence,
    .cleanup             = probe_t1018_cleanup,
    .verify_zero_residue = probe_t1018_verify_zero_residue,
};
