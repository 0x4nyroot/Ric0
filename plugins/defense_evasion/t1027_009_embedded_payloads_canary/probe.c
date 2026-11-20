/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.009 - Obfuscated Files or Information: Embedded Payloads & Overlay Probe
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
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1027_009_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_009_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments");
    const char *verdict = (st == RICO_PATH_WRITABLE) ? "ATTACHMENTS_POLICY_KEY_WRITABLE" : "WINDOWS_ATTACHMENT_POLICY_HARDENED";
    char telemetry[512];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1027.009\",\"reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1027.009 Windows attachment boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/self/exe", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/mime.types", &p2_exists, &p2_blocked);

    char target_bin[256] = "/proc/self/exe";
    (void)rico_probe_param_get_str(ctx->params_json, "binary_path", target_bin, sizeof(target_bin), "/proc/self/exe");
    if (strcmp(target_bin, "/proc/self/exe") == 0) {
        char tp[256] = {0};
        if (rico_probe_param_get_str(ctx->params_json, "target_path", tp, sizeof(tp), "") == 0 && tp[0] != '\0') {
            snprintf(target_bin, sizeof(target_bin), "%s", tp);
        }
    }

    rico_probe_elf_info_t elf;
    memset(&elf, 0, sizeof(elf));
    (void)rico_probe_inspect_elf_file(target_bin, &elf);

    bool embedded_magic_found = false;
    uint8_t xor_key_found = 0;
    if (elf.is_elf && elf.overlay_bytes >= 16U) {
        FILE *fp = fopen(target_bin, "rb");
        if (fp) {
            if (fseek(fp, (long)elf.section_end_offset, SEEK_SET) == 0) {
                uint8_t ov[4096];
                size_t nr = fread(ov, 1, sizeof(ov), fp);
                for (size_t off = 0; off + 4 <= nr; off++) {
                    uint8_t k = (uint8_t)(ov[off] ^ 0x7FU);
                    if ((uint8_t)(ov[off + 1] ^ k) == 'E' &&
                        (uint8_t)(ov[off + 2] ^ k) == 'L' &&
                        (uint8_t)(ov[off + 3] ^ k) == 'F') {
                        embedded_magic_found = true;
                        xor_key_found = k;
                        break;
                    }
                }
                rico_probe_secure_zero(ov, sizeof(ov));
            }
            fclose(fp);
        }
    }

    const char *verdict;
    if ((p2_exists && !p2_blocked)) {
        verdict = "MIME_TYPES_WRITABLE";
    } else if (embedded_magic_found) {
        verdict = "EMBEDDED_ELF_HEADER_IN_OVERLAY_DETECTED";
    } else if (elf.is_elf && elf.overlay_bytes > 4096U && elf.trailing_entropy > 6.8) {
        verdict = "HIGH_ENTROPY_OVERLAY_DETECTED";
    } else if (elf.is_elf) {
        verdict = "ELF_OVERLAY_CLEAN_NO_EMBEDDED_HEADER";
    } else {
        verdict = "TARGET_NOT_ELF_BINARY_AUDITED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.009\",\"elf_parsed\":%s,\"overlay_bytes\":%llu,"
             "\"trailing_entropy\":%.3f,\"embedded_elf_in_overlay\":%s,\"recovered_xor_key\":\"0x%02x\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             elf.is_elf ? "true" : "false", (unsigned long long)elf.overlay_bytes,
             elf.trailing_entropy, embedded_magic_found ? "true" : "false", (unsigned int)xor_key_found,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1027.009 Overlay & embedded payload audit (overlay=%llu, entropy=%.2f): %s",
             (unsigned long long)elf.overlay_bytes, elf.trailing_entropy, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1027_009_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "embedded_payloads_canary", "t1027-009-embedded-payloads", ctx->telemetry_json);
}

static int probe_t1027_009_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_009_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_009 = {
    .plugin_id           = "plugin-mitre-t1027-009-embedded-payloads",
    .name                = "Obfuscated Files or Information: Embedded Payloads Canary Probe",
    .technique_id        = "T1027.009",
    .tactic              = "defense_evasion",
    .description         = "Atomic probe scanning trailing post-section ELF overlays for embedded or single-byte XOR-masked secondary headers and high-entropy payloads",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_009_pre_check,
    .execute             = probe_t1027_009_execute,
    .gather_evidence     = probe_t1027_009_gather_evidence,
    .cleanup             = probe_t1027_009_cleanup,
    .verify_zero_residue = probe_t1027_009_verify_zero_residue,
};
