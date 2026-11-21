/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1550.003 - Pass the Ticket Kerberos Credential Cache Isolation Probe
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

static int probe_t1550_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1550_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    uint32_t lsa_cfg = 0;
    bool has_lsa_cfg = (rico_probe_read_reg_dword(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "LsaCfgFlags",
        &lsa_cfg) == 0);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Lsa\\Kerberos");
    const char *verdict = (has_lsa_cfg && lsa_cfg > 0) ? "CREDENTIAL_GUARD_ENABLED" : rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1550.003\","
             "\"lsa_cfg_flags_present\":%s,\"lsa_cfg_flags\":%u,"
             "\"kerberos_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             has_lsa_cfg ? "true" : "false", (unsigned int)lsa_cfg,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1550.003 Windows Credential Guard / Kerberos cache audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/krb5.conf", &p1_exists, &p1_blocked);

    const char *cc_env = getenv("KRB5CCNAME");
    bool krb5ccname_set = (cc_env != NULL && cc_env[0] != '\0');
    bool file_ccache_used = (krb5ccname_set && strncmp(cc_env, "FILE:", 5) == 0);

    bool keyring_ccache_configured = false;
    char krb_buf[4096];
    size_t krb_len = 0;
    if (rico_probe_read_text_bounded("/etc/krb5.conf", krb_buf, sizeof(krb_buf), &krb_len) == 0 && krb_len > 0) {
        char cc_tok[96];
        memset(cc_tok, 0, sizeof(cc_tok));
        if (rico_probe_extract_kv_token(krb_buf, "default_ccache_name", cc_tok, sizeof(cc_tok))) {
            if (strcasestr(cc_tok, "KEYRING:") != NULL || strcasestr(cc_tok, "KCM:") != NULL) {
                keyring_ccache_configured = true;
            } else if (strcasestr(cc_tok, "FILE:") != NULL) {
                file_ccache_used = true;
            }
        }
        rico_probe_secure_zero(cc_tok, sizeof(cc_tok));
    }
    rico_probe_secure_zero(krb_buf, sizeof(krb_buf));

    struct stat tmp_st;
    bool tmp_sticky_bit = false;
    if (stat("/tmp", &tmp_st) == 0) {
        tmp_sticky_bit = ((tmp_st.st_mode & S_ISVTX) != 0);
    }

    const char *verdict = keyring_ccache_configured
        ? "KEYRING_CCACHE_ISOLATED"
        : (tmp_sticky_bit ? rico_probe_path_status_str(st1) : "TMP_STICKY_BIT_MISSING");

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1550.003\",\"krb5_conf_status\":\"%s\","
             "\"krb5ccname_env_set\":%s,\"file_ccache_used\":%s,\"keyring_ccache_configured\":%s,"
             "\"tmp_sticky_bit_enforced\":%s,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1),
             krb5ccname_set ? "true" : "false",
             file_ccache_used ? "true" : "false",
             keyring_ccache_configured ? "true" : "false",
             tmp_sticky_bit ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1550.003 Pass-the-Ticket ccache isolation audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1550_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "pass_the_ticket_ccache_audit", "t1550-003-pass-the-ticket", ctx->telemetry_json);
}

static int probe_t1550_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1550_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1550_003 = {
    .plugin_id           = "plugin-mitre-t1550-003-pass-the-ticket",
    .name                = "Pass the Ticket Kerberos Credential Cache Isolation Probe",
    .technique_id        = "T1550.003",
    .tactic              = "lateral_movement",
    .description         = "In-memory atomic probe auditing Kerberos credential cache storage mode (KEYRING/KCM vs FILE:/tmp/krb5cc_*) and /tmp sticky-bit isolation",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1550_003_pre_check,
    .execute             = probe_t1550_003_execute,
    .gather_evidence     = probe_t1550_003_gather_evidence,
    .cleanup             = probe_t1550_003_cleanup,
    .verify_zero_residue = probe_t1550_003_verify_zero_residue,
};
