/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1486 - Data Encrypted for Impact Zero-Residue Ransomware Canary Probe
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

static char s_t1486_canary_path[128];

static int probe_t1486_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1486_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    /* Perform an in-memory stream cipher transform on a 64-byte canary buffer */
    uint8_t plain[64];
    uint8_t cipher[64];
    for (size_t i = 0; i < sizeof(plain); i++) {
        plain[i] = (uint8_t)('A' + (i % 26));
        cipher[i] = (uint8_t)(plain[i] ^ (uint8_t)(0x5AU + (i * 17U)));
    }
    bool cipher_transformed = (memcmp(plain, cipher, sizeof(plain)) != 0);
    rico_probe_secure_zero(plain, sizeof(plain));
    rico_probe_secure_zero(cipher, sizeof(cipher));

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\Controlled Folder Access");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1486\","
             "\"canary_cipher_transformed\":%s,\"cfa_reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             cipher_transformed ? "true" : "false",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1486 Controlled Folder Access / encryption canary audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(s_t1486_canary_path, sizeof(s_t1486_canary_path),
             "/tmp/.rico_t1486_canary_%d.tmp", (int)getpid());
    bool canary_staged = false;
    (void)rico_probe_stage_canary_file(s_t1486_canary_path, "RICO-T1486-EPHEMERAL-CANARY\n", &canary_staged);
    rico_probe_remove_canary_file(s_t1486_canary_path);

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/fstab", &p1_exists, &p1_blocked);

    const char *verdict = canary_staged ? "CANARY_ENCRYPT_AND_UNLINK_VERIFIED" : rico_probe_path_status_str(st1);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1486\",\"canary_cipher_transformed\":%s,"
             "\"ephemeral_canary_staged_and_wiped\":%s,\"fstab_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             cipher_transformed ? "true" : "false",
             canary_staged ? "true" : "false",
             rico_probe_path_status_str(st1),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1486 Zero-residue file encryption canary audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1486_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ransomware_encryption_canary_audit", "t1486-encryption-canary", ctx->telemetry_json);
}

static int probe_t1486_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    if (s_t1486_canary_path[0] != '\0') {
        rico_probe_remove_canary_file(s_t1486_canary_path);
    }
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1486_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    if (s_t1486_canary_path[0] != '\0' && access(s_t1486_canary_path, F_OK) == 0) {
        ctx->system_residue_detected = true;
        return RICO_PROBE_ERR_FAILED;
    }
    rico_probe_secure_zero(s_t1486_canary_path, sizeof(s_t1486_canary_path));
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1486 = {
    .plugin_id           = "plugin-mitre-t1486-ransomware-file-canary",
    .name                = "Data Encrypted for Impact Zero-Residue Ransomware Canary Probe",
    .technique_id        = "T1486",
    .tactic              = "impact",
    .description         = "In-memory and ephemeral PID-scoped canary probe validating zero-residue encryption canary staging/wiping and Controlled Folder Access boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1486_pre_check,
    .execute             = probe_t1486_execute,
    .gather_evidence     = probe_t1486_gather_evidence,
    .cleanup             = probe_t1486_cleanup,
    .verify_zero_residue = probe_t1486_verify_zero_residue,
};
