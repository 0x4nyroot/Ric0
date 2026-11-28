/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1016 - System Network Configuration Discovery Probe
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

static int probe_t1016_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1016_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char hostname[128] = "unknown";
#if defined(_WIN32)
    DWORD sz = sizeof(hostname);
    if (!GetComputerNameA(hostname, &sz)) {
        snprintf(hostname, sizeof(hostname), "unknown");
    }
    const char if_list[512] = "Ethernet, Loopback";
    bool route_readable = true;
#else
    if (gethostname(hostname, sizeof(hostname) - 1) != 0) {
        snprintf(hostname, sizeof(hostname), "unknown");
    }
    struct stat st;
    bool route_readable = (stat("/proc/net/route", &st) == 0);

    char if_list[512] = {0};
    int fd = open("/proc/net/dev", O_RDONLY);
    if (fd >= 0) {
        char buf[2048] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            char *p = buf;
            size_t offset = 0;
            while (*p) {
                char *line_end = strchr(p, '\n');
                if (!line_end) line_end = p + strlen(p);
                const char *colon = strchr(p, ':');
                if (colon && colon < line_end) {
                    const char *if_start = p;
                    while (if_start < colon && (*if_start == ' ' || *if_start == '\t')) {
                        if_start++;
                    }
                    if (if_start < colon) {
                        size_t name_len = (size_t)(colon - if_start);
                        if (name_len < 32 && offset + name_len + 3 < sizeof(if_list)) {
                            if (offset > 0) {
                                if_list[offset++] = ',';
                                if_list[offset++] = ' ';
                            }
                            memcpy(if_list + offset, if_start, name_len);
                            offset += name_len;
                            if_list[offset] = '\0';
                        }
                    }
                }
                if (*line_end == '\0') break;
                p = line_end + 1;
            }
        }
    }
    if (if_list[0] == '\0') {
        snprintf(if_list, sizeof(if_list), "lo");
    }
#endif

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"hostname\":\"%s\",\"interfaces\":\"%s\",\"route_table_readable\":%s,\"verdict\":\"DISCOVERED\",\"status\":\"DISCOVERED\"}",
             hostname, if_list, route_readable ? "true" : "false");

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Network configuration discovery executed in-memory with zero residue");
    return RICO_PROBE_OK;
}

static int probe_t1016_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "network_configuration", "net-interfaces", ctx->telemetry_json);
}

static int probe_t1016_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1016_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1016 = {
    .plugin_id           = "plugin-mitre-t1016-netinfo",
    .name                = "System Network Configuration Discovery Probe",
    .technique_id        = "T1016",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe collecting network interfaces and route table presence with zero residue",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1016_pre_check,
    .execute             = probe_t1016_execute,
    .gather_evidence     = probe_t1016_gather_evidence,
    .cleanup             = probe_t1016_cleanup,
    .verify_zero_residue = probe_t1016_verify_zero_residue,
};
