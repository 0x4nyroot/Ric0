/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1221 - Template Injection: OOXML Remote Relationship Boundary & Canary Probe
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

static void t1221_canary_path(char *buf, size_t cap) {
#if defined(_WIN32)
    const char *tmp = getenv("TEMP");
    snprintf(buf, cap, "%s\\rico_t1221_rels.xml", (tmp && tmp[0]) ? tmp : "C:\\Windows\\Temp");
#else
    snprintf(buf, cap, "/tmp/.rico_t1221_%ld.rels", (long)getpid());
#endif
}

static int probe_t1221_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1221_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t block_net = 0;
    rico_probe_path_status_t st = rico_probe_audit_reg_write(
        RICO_REG_HKCU, "SOFTWARE\\Policies\\Microsoft\\office\\16.0\\word\\security");
    (void)rico_probe_read_reg_dword(
        RICO_REG_HKCU, "SOFTWARE\\Policies\\Microsoft\\office\\16.0\\word\\security",
        "blockcontentexecutionfrominternet", &block_net);
    const char *verdict = (st == RICO_PATH_WRITABLE)
        ? "WORD_SECURITY_POLICY_WRITABLE"
        : (block_net ? "OFFICE_INTERNET_TEMPLATE_EXEC_BLOCKED" : "OFFICE_TEMPLATE_HARDENING_ABSENT");
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1221\","
             "\"word_policy_reg_status\":\"%s\",\"block_internet_content\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st), (unsigned int)block_net, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1221 Windows Office template policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/libreoffice", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/lib/libreoffice", &p2_exists, &p2_blocked);

    static const char *const k_office[] = { "libreoffice", "soffice" };
    char office_bin[128] = {0};
    bool office_in_path = (rico_probe_check_bin_in_path(k_office, 2, office_bin, sizeof(office_bin)) == RICO_PROBE_OK);

    /* Stage ephemeral OOXML .rels template canary file on disk, parse back & verify markers, then unlink */
    static const char k_rels_canary[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<Relationships><Relationship Id=\"rId1337\" "
        "Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate\" "
        "Target=\"https://127.0.0.1/rico_canary.dotm\" TargetMode=\"External\"/></Relationships>\n";

    char rpath[256] = {0};
    t1221_canary_path(rpath, sizeof(rpath));
    bool staged = false, parsed_ok = false;
    (void)rico_probe_stage_canary_file(rpath, k_rels_canary, &staged);
    if (staged) {
        static const char *const k_rel_toks[] = { "relationships/attachedTemplate", "TargetMode=\"External\"" };
        (void)rico_probe_scan_file_tokens(rpath, k_rel_toks, 2, &parsed_ok, NULL, NULL, 0);
    }
    rico_probe_remove_canary_file(rpath);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked))
        ? "LIBREOFFICE_CONFIG_WRITABLE"
        : (parsed_ok ? "OOXML_TEMPLATE_CANARY_ROUNDTRIP_VERIFIED" : "OOXML_CANARY_STAGE_BLOCKED");

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1221\",\"office_suite_installed\":%s,\"office_bin\":\"%s\","
             "\"rels_canary_staged\":%s,\"rels_markers_verified\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             office_in_path ? "true" : "false", office_bin,
             staged ? "true" : "false", parsed_ok ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1221 OOXML template injection boundary & canary audit (office=%s): %s",
             office_in_path ? office_bin : "none", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1221_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ooxml_template_injection_canary", "t1221-template-injection", ctx->telemetry_json);
}

static int probe_t1221_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char rpath[256] = {0};
    t1221_canary_path(rpath, sizeof(rpath));
    rico_probe_remove_canary_file(rpath);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1221_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char rpath[256] = {0};
    t1221_canary_path(rpath, sizeof(rpath));
#if !defined(_WIN32)
    ctx->system_residue_detected = (access(rpath, F_OK) == 0);
#else
    ctx->system_residue_detected = false;
#endif
    return ctx->system_residue_detected ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1221 = {
    .plugin_id           = "plugin-mitre-t1221-template-injection",
    .name                = "Template Injection: OOXML Remote Relationship Canary Probe",
    .technique_id        = "T1221",
    .tactic              = "defense_evasion",
    .description         = "Atomic probe auditing Office/LibreOffice template directories and staging/verifying/unlinking an ephemeral OOXML TargetMode=External relationship canary file",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1221_pre_check,
    .execute             = probe_t1221_execute,
    .gather_evidence     = probe_t1221_gather_evidence,
    .cleanup             = probe_t1221_cleanup,
    .verify_zero_residue = probe_t1221_verify_zero_residue,
};
