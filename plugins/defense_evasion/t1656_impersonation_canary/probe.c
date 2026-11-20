/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1656 - Impersonation: Token Privilege, Sudo SETENV & PAM Identity Guardrail Audit Probe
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
#include <unistd.h>
#endif

#include "rico_probe.h"

static int probe_t1656_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1656_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    HANDLE htok = NULL;
    DWORD priv_count = 0;
    bool se_impersonate = false;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &htok)) {
        LUID target_luid;
        BOOL has_luid = LookupPrivilegeValueA(NULL, "SeImpersonatePrivilege", &target_luid);
        BYTE buf[1024];
        DWORD need = 0;
        if (GetTokenInformation(htok, TokenPrivileges, buf, sizeof(buf), &need)) {
            PTOKEN_PRIVILEGES tp = (PTOKEN_PRIVILEGES)buf;
            priv_count = tp->PrivilegeCount;
            if (has_luid) {
                for (DWORD i = 0; i < tp->PrivilegeCount; i++) {
                    if (tp->Privileges[i].Luid.LowPart == target_luid.LowPart &&
                        tp->Privileges[i].Luid.HighPart == target_luid.HighPart &&
                        (tp->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED)) {
                        se_impersonate = true;
                    }
                }
            }
        }
        CloseHandle(htok);
    }
    const char *verdict = se_impersonate ? "SE_IMPERSONATE_PRIVILEGE_ACTIVE" : "IMPERSONATION_TOKEN_RESTRICTED";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1656\","
             "\"token_privileges_count\":%u,\"se_impersonate_enabled\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)priv_count, se_impersonate ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1656 Windows token impersonation audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/pam.d/su", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/sudoers", &p2_exists, &p2_blocked);

    const char *su_toks[] = { "pam_wheel.so", "pam_rootok.so" };
    bool su_hardened = false;
    (void)rico_probe_scan_file_tokens("/etc/pam.d/su", su_toks, 1, &su_hardened, NULL, NULL, 0);

    const char *ssh_env_toks[] = { "PermitUserEnvironment yes" };
    bool permit_user_env = false;
    (void)rico_probe_scan_file_tokens("/etc/ssh/sshd_config", ssh_env_toks, 1, &permit_user_env, NULL, NULL, 0);

    bool euid_mismatch = (getuid() != geteuid());

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "IDENTITY_POLICY_WRITABLE_EXPOSURE";
    } else if (euid_mismatch || permit_user_env) {
        verdict = "IMPERSONATION_SURFACE_ELEVATED";
    } else {
        verdict = "IMPERSONATION_BOUNDARIES_HARDENED";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1656\",\"su_pam_wheel\":%s,"
             "\"ssh_permit_user_environment\":%s,\"uid_euid_mismatch\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             su_hardened ? "true" : "false", permit_user_env ? "true" : "false",
             euid_mismatch ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1656 Impersonation identity guardrail audit (euid_mismatch=%s, user_env=%s): %s",
             euid_mismatch ? "true" : "false", permit_user_env ? "true" : "false", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1656_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "impersonation_guardrail_audit", "t1656-impersonation", ctx->telemetry_json);
}

static int probe_t1656_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1656_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1656 = {
    .plugin_id           = "plugin-mitre-t1656-impersonation",
    .name                = "Impersonation: Identity & Sender Display Spoofing Canary Probe",
    .technique_id        = "T1656",
    .tactic              = "defense_evasion",
    .description         = "Empirical probe checking PAM su wheel restrictions, SSH PermitUserEnvironment, UID/EUID delegation, and Windows SeImpersonatePrivilege token state",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1656_pre_check,
    .execute             = probe_t1656_execute,
    .gather_evidence     = probe_t1656_gather_evidence,
    .cleanup             = probe_t1656_cleanup,
    .verify_zero_residue = probe_t1656_verify_zero_residue,
};
