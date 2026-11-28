/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.008 - Obfuscated Files or Information: Stripped Payloads Indicator Probe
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

static int probe_t1027_008_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_008_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options");
    const char *verdict = (st == RICO_PATH_WRITABLE) ? "IFEO_REGISTRY_WRITABLE" : "WINDOWS_IFEO_BOUNDARY_HARDENED";
    char telemetry[512];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1027.008\",\"ifeo_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1027.008 Windows IFEO boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/self/exe", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/ld.so.cache", &p2_exists, &p2_blocked);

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

    static const char *const k_strip_tools[] = { "strip", "eu-strip", "llvm-strip" };
    char strip_path[128] = {0};
    bool strip_in_path = (rico_probe_check_bin_in_path(k_strip_tools, 3, strip_path, sizeof(strip_path)) == RICO_PROBE_OK);

    bool stripped = (elf.is_elf && (!elf.has_symtab || elf.section_count == 0));
    const char *verdict;
    if ((p2_exists && !p2_blocked)) {
        verdict = "LD_SO_CACHE_WRITABLE";
    } else if (elf.is_elf && stripped) {
        verdict = "STRIPPED_BINARY_SYMTAB_ABSENT";
    } else if (elf.is_elf) {
        verdict = "ELF_SYMBOL_TABLE_PRESENT";
    } else {
        verdict = "TARGET_NOT_ELF_BINARY_AUDITED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.008\",\"elf_parsed\":%s,\"section_header_count\":%u,"
             "\"has_symtab\":%s,\"has_debug_info\":%s,\"stripped_binary_detected\":%s,"
             "\"strip_tool_in_path\":%s,\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             elf.is_elf ? "true" : "false", (unsigned int)elf.section_count,
             elf.has_symtab ? "true" : "false", elf.has_debug_info ? "true" : "false",
             stripped ? "true" : "false", strip_in_path ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1027.008 ELF stripped payload audit (sections=%u, symtab=%s, debug=%s): %s",
             (unsigned int)elf.section_count, elf.has_symtab ? "yes" : "no",
             elf.has_debug_info ? "yes" : "no", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1027_008_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "stripped_payloads_indicator", "t1027-008-stripped-payloads", ctx->telemetry_json);
}

static int probe_t1027_008_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_008_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_008 = {
    .plugin_id           = "plugin-mitre-t1027-008-stripped-payloads",
    .name                = "Obfuscated Files or Information: Stripped Payloads Indicator Probe",
    .technique_id        = "T1027.008",
    .tactic              = "defense_evasion",
    .description         = "Atomic probe parsing ELF section headers (.symtab, .debug_info) and strip utility availability to detect stripped payload indicators",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_008_pre_check,
    .execute             = probe_t1027_008_execute,
    .gather_evidence     = probe_t1027_008_gather_evidence,
    .cleanup             = probe_t1027_008_cleanup,
    .verify_zero_residue = probe_t1027_008_verify_zero_residue,
};
