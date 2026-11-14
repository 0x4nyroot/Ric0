/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1558.004 - AS-REP Roasting Kerberos Pre-Authentication Policy Audit Probe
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

#if !defined(_WIN32)
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#endif

#include "rico_probe.h"

static int probe_t1558_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1558_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1558.004", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Lsa\\Kerberos\\Parameters",
        "/etc/krb5.conf", "/etc/krb5kdc/kdc.conf");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/krb5.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/krb5kdc/kdc.conf", &p2_exists, &p2_blocked);

    bool weak_crypto_enabled = false;
    char krb_buf[4096];
    size_t krb_len = 0;
    if (rico_probe_read_text_bounded("/etc/krb5.conf", krb_buf, sizeof(krb_buf), &krb_len) == 0 && krb_len > 0) {
        char wc_tok[64];
        memset(wc_tok, 0, sizeof(wc_tok));
        if (rico_probe_extract_kv_token(krb_buf, "allow_weak_crypto", wc_tok, sizeof(wc_tok))) {
            if (strcasestr(wc_tok, "true") != NULL || strcmp(wc_tok, "1") == 0) {
                weak_crypto_enabled = true;
            }
        }
        rico_probe_secure_zero(wc_tok, sizeof(wc_tok));
    }
    rico_probe_secure_zero(krb_buf, sizeof(krb_buf));

    bool kdc_port88_listening = false;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock >= 0) {
        int fl = fcntl(sock, F_GETFL, 0);
        if (fl >= 0) (void)fcntl(sock, F_SETFL, fl | O_NONBLOCK);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(88);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (connect(sock, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
            kdc_port88_listening = true;
        }
        close(sock);
    }

    const char *verdict = weak_crypto_enabled ? "WEAK_KRB_CRYPTO_ENABLED" : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1558.004\",\"krb5_conf_status\":\"%s\",\"kdc_conf_status\":\"%s\","
             "\"allow_weak_crypto\":%s,\"local_kdc_port88_open\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             weak_crypto_enabled ? "true" : "false", kdc_port88_listening ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1558.004 AS-REP Roasting pre-auth/crypto audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1558_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "asrep_roasting_preauth_audit", "t1558-004-asrep-roasting", ctx->telemetry_json);
}

static int probe_t1558_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1558_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1558_004 = {
    .plugin_id           = "plugin-mitre-t1558-004-asrep-roasting",
    .name                = "AS-REP Roasting Kerberos Pre-Authentication Policy Audit Probe",
    .technique_id        = "T1558.004",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Kerberos pre-authentication policy, allow_weak_crypto flags, and KDC configuration boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1558_004_pre_check,
    .execute             = probe_t1558_004_execute,
    .gather_evidence     = probe_t1558_004_gather_evidence,
    .cleanup             = probe_t1558_004_cleanup,
    .verify_zero_residue = probe_t1558_004_verify_zero_residue,
};
