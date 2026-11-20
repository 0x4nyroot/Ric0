/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.002 - Obfuscated Files or Information: Software Packing Indicator Probe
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

static int probe_t1027_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System");
    const char *verdict = (st == RICO_PATH_WRITABLE) ? "SYSTEM_POLICY_KEY_WRITABLE" : "WINDOWS_PACKER_POLICY_HARDENED";
    char telemetry[512];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1027.002\",\"reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1027.002 Windows policy boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/self/exe", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/ld.so.cache", &p2_exists, &p2_blocked);

    char target_bin[256] = "/proc/self/exe";
    (void)rico_probe_param_get_str(ctx->params_json, "binary_path", target_bin, sizeof(target_bin), "/proc/self/exe");

    rico_probe_elf_info_t elf;
    memset(&elf, 0, sizeof(elf));
    (void)rico_probe_inspect_elf_file(target_bin, &elf);

    static const char *const k_packer_sigs[] = { "UPX!", "UPX0", "UPX1", "MPRESS" };
    bool packer_sig = false;
    char matched_sig[32] = {0};
    (void)rico_probe_scan_file_tokens(target_bin, k_packer_sigs, 4, &packer_sig, NULL, matched_sig, sizeof(matched_sig));

    static const char *const k_upx_bin[] = { "upx" };
    char upx_path[128] = {0};
    bool upx_in_path = (rico_probe_check_bin_in_path(k_upx_bin, 1, upx_path, sizeof(upx_path)) == RICO_PROBE_OK);

    const char *verdict;
    if (packer_sig || (elf.is_elf && elf.has_wx_segment && elf.trailing_entropy > 7.2)) {
        verdict = "PACKED_SIGNATURE_OR_WX_HIGH_ENTROPY";
    } else if ((p2_exists && !p2_blocked)) {
        verdict = "LD_SO_CACHE_WRITABLE";
    } else if (elf.is_elf) {
        verdict = "ELF_UNPACKED_WX_HARDENED";
    } else {
        verdict = rico_probe_boundary_verdict(st1, st2);
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.002\",\"elf_parsed\":%s,\"has_wx_segment\":%s,\"has_nx_stack\":%s,"
             "\"trailing_entropy\":%.3f,\"packer_sig_detected\":%s,\"matched_sig\":\"%s\","
             "\"upx_tool_in_path\":%s,\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             elf.is_elf ? "true" : "false", elf.has_wx_segment ? "true" : "false",
             elf.has_nx_stack ? "true" : "false", elf.trailing_entropy,
             packer_sig ? "true" : "false", matched_sig, upx_in_path ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1027.002 ELF packing & entropy audit (wx=%s, entropy=%.2f): %s",
             elf.has_wx_segment ? "yes" : "no", elf.trailing_entropy, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1027_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "software_packing_indicator", "t1027-002-software-packing", ctx->telemetry_json);
}

static int probe_t1027_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_002 = {
    .plugin_id           = "plugin-mitre-t1027-002-software-packing",
    .name                = "Obfuscated Files or Information: Software Packing Indicator Probe",
    .technique_id        = "T1027.002",
    .tactic              = "defense_evasion",
    .description         = "Atomic probe inspecting ELF PT_LOAD W^X segments, PT_GNU_STACK NX flags, UPX/MPRESS binary signatures, and trailing byte Shannon entropy",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_002_pre_check,
    .execute             = probe_t1027_002_execute,
    .gather_evidence     = probe_t1027_002_gather_evidence,
    .cleanup             = probe_t1027_002_cleanup,
    .verify_zero_residue = probe_t1027_002_verify_zero_residue,
};
