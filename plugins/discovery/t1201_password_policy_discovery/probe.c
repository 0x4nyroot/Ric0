/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1201 - Password Policy Complexity and Aging Discovery Probe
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

static int probe_t1201_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

#if !defined(_WIN32)
static void extract_login_def(const char *buf, const char *key, char *out, size_t out_cap) {
    if (!buf || !key || !out || out_cap == 0) return;
    snprintf(out, out_cap, "unset");
    size_t klen = strlen(key);
    const char *p = buf;
    while (p && *p) {
        const char *eol = strchr(p, '\n');
        size_t linelen = eol ? (size_t)(eol - p) : strlen(p);
        while (linelen > 0 && (*p == ' ' || *p == '\t')) {
            p++;
            linelen--;
        }
        if (linelen > klen && *p != '#' && strncmp(p, key, klen) == 0 &&
            (p[klen] == ' ' || p[klen] == '\t')) {
            const char *val = p + klen;
            size_t rem = linelen - klen;
            while (rem > 0 && (*val == ' ' || *val == '\t')) {
                val++;
                rem--;
            }
            size_t tok = 0;
            while (tok < rem && val[tok] != ' ' && val[tok] != '\t' &&
                   val[tok] != '\r' && val[tok] != '#') {
                tok++;
            }
            char raw[48];
            size_t copy_len = tok < sizeof(raw) - 1 ? tok : sizeof(raw) - 1;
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

static int probe_t1201_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1201", RICO_REG_HKLM, "SAM\\SAM\\Domains\\Account",
        "/etc/login.defs", "/etc/security/pwquality.conf");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/login.defs", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/security/pwquality.conf", &p2_exists, &p2_blocked);

    bool defs_readable = false;
    char pass_max[32];
    char pass_min[32];
    char encrypt_method[32];
    snprintf(pass_max, sizeof(pass_max), "unreadable");
    snprintf(pass_min, sizeof(pass_min), "unreadable");
    snprintf(encrypt_method, sizeof(encrypt_method), "unreadable");

    char defs_buf[16384];
    size_t defs_len = 0;
    if (rico_probe_read_text_bounded("/etc/login.defs", defs_buf, sizeof(defs_buf), &defs_len) == 0 && defs_len > 0) {
        defs_readable = true;
        extract_login_def(defs_buf, "PASS_MAX_DAYS", pass_max, sizeof(pass_max));
        extract_login_def(defs_buf, "PASS_MIN_DAYS", pass_min, sizeof(pass_min));
        extract_login_def(defs_buf, "ENCRYPT_METHOD", encrypt_method, sizeof(encrypt_method));
    }
    rico_probe_secure_zero(defs_buf, sizeof(defs_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1201\",\"login_defs_status\":\"%s\",\"pwquality_status\":\"%s\","
             "\"login_defs_readable\":%s,\"pass_max_days\":\"%s\",\"pass_min_days\":\"%s\","
             "\"encrypt_method\":\"%s\",\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             defs_readable ? "true" : "false", pass_max, pass_min, encrypt_method,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1201 password policy posture audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1201_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "password_policy_discovery", "t1201-pwdpolicy-audit", ctx->telemetry_json);
}

static int probe_t1201_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1201_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1201 = {
    .plugin_id           = "plugin-mitre-t1201-password-policy",
    .name                = "Password Policy Complexity and Aging Discovery Probe",
    .technique_id        = "T1201",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe inspecting /etc/login.defs and /etc/security/pwquality.conf password complexity parameters",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1201_pre_check,
    .execute             = probe_t1201_execute,
    .gather_evidence     = probe_t1201_gather_evidence,
    .cleanup             = probe_t1201_cleanup,
    .verify_zero_residue = probe_t1201_verify_zero_residue,
};
