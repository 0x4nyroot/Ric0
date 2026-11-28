/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1069.002 - Domain Groups NSS and SSSD Resolution Discovery Probe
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
#include <errno.h>
#include <stdbool.h>

#if !defined(_WIN32)
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#endif

#include "rico_probe.h"

static int probe_t1069_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

#if !defined(_WIN32) && !defined(RICO_WIN32_SHIM_TEST)
static void extract_nss_sources(const char *buf, const char *key, char *out, size_t out_cap) {
    if (!buf || !key || !out || out_cap == 0) return;
    snprintf(out, out_cap, "none");
    size_t klen = strlen(key);
    const char *p = buf;
    while (p && *p) {
        const char *eol = strchr(p, '\n');
        size_t linelen = eol ? (size_t)(eol - p) : strlen(p);
        while (linelen > 0 && (*p == ' ' || *p == '\t')) {
            p++;
            linelen--;
        }
        if (linelen > klen && *p != '#' && strncmp(p, key, klen) == 0 && p[klen] == ':') {
            const char *val = p + klen + 1;
            size_t rem = linelen - (klen + 1);
            while (rem > 0 && (*val == ' ' || *val == '\t')) {
                val++;
                rem--;
            }
            const char *hash = memchr(val, '#', rem);
            if (hash) rem = (size_t)(hash - val);
            while (rem > 0 && (val[rem - 1] == ' ' || val[rem - 1] == '\t' || val[rem - 1] == '\r')) {
                rem--;
            }
            char raw[96];
            size_t copy_len = rem < sizeof(raw) - 1 ? rem : sizeof(raw) - 1;
            memcpy(raw, val, copy_len);
            raw[copy_len] = '\0';
            if (copy_len > 0) {
                rico_probe_sanitize_json_ascii(raw, out, out_cap);
            }
            rico_probe_secure_zero(raw, sizeof(raw));
            return;
        }
        p = eol ? (eol + 1) : NULL;
    }
}
#endif

static int probe_t1069_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    return rico_probe_exec_boundary_audit(
        ctx, "T1069.002", RICO_REG_HKLM,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy",
        "/etc/nsswitch.conf", "/etc/sudoers");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/nsswitch.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/sudoers", &p2_exists, &p2_blocked);

    bool nss_readable = false;
    char passwd_sources[96];
    char group_sources[96];
    snprintf(passwd_sources, sizeof(passwd_sources), "unreadable");
    snprintf(group_sources, sizeof(group_sources), "unreadable");

    char nss_buf[4096];
    size_t nss_len = 0;
    if (rico_probe_read_text_bounded("/etc/nsswitch.conf", nss_buf, sizeof(nss_buf), &nss_len) == 0 && nss_len > 0) {
        nss_readable = true;
        extract_nss_sources(nss_buf, "passwd", passwd_sources, sizeof(passwd_sources));
        extract_nss_sources(nss_buf, "group", group_sources, sizeof(group_sources));
    }
    rico_probe_secure_zero(nss_buf, sizeof(nss_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1069.002\",\"nsswitch_status\":\"%s\",\"sudoers_status\":\"%s\","
             "\"nsswitch_readable\":%s,\"passwd_sources\":\"%s\",\"group_sources\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             nss_readable ? "true" : "false", passwd_sources, group_sources,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1069.002 domain/NSS identity boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1069_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "domain_groups_discovery", "t1069-002-domgroups-audit", ctx->telemetry_json);
}

static int probe_t1069_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1069_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1069_002 = {
    .plugin_id           = "plugin-mitre-t1069-002-domain-groups",
    .name                = "Domain Groups NSS and SSSD Resolution Discovery Probe",
    .technique_id        = "T1069.002",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe inspecting /etc/nsswitch.conf group resolution providers and domain sudoers mappings",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1069_002_pre_check,
    .execute             = probe_t1069_002_execute,
    .gather_evidence     = probe_t1069_002_gather_evidence,
    .cleanup             = probe_t1069_002_cleanup,
    .verify_zero_residue = probe_t1069_002_verify_zero_residue,
};
