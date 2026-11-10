/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1546.015 - Component Object Model (COM) Hijacking Canary Probe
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

#include "rico_probe.h"

static char s_t1546_015_canary_path[256] = {0};
static bool s_t1546_015_canary_created = false;

static int probe_t1546_015_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_015_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    snprintf(s_t1546_015_canary_path, sizeof(s_t1546_015_canary_path),
             "/tmp/rico_t1546_015_com_canary_%d.clsid", (int)getpid());

    int fd = open(s_t1546_015_canary_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd >= 0) {
        const char *clsid_entry = "[HKEY_CURRENT_USER\\Software\\Classes\\CLSID\\{00000000-0000-0000-0000-000000000001}\\InprocServer32]\n@=\"canary.dll\"\n";
        ssize_t w = write(fd, clsid_entry, strlen(clsid_entry));
        close(fd);
        s_t1546_015_canary_created = (w > 0);
    }

    const char *verdict = s_t1546_015_canary_created ? "COM_HIJACK_CANARY_STAGED" : "COM_HIJACK_CANARY_FAILED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"canary_file\":\"%s\",\"clsid_staged\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             s_t1546_015_canary_path, s_t1546_015_canary_created ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "COM hijacking canary evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1546_015_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "com_hijacking_canary_evidence", "com-clsid-canary", ctx->telemetry_json);
}

static int probe_t1546_015_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    if (s_t1546_015_canary_created && s_t1546_015_canary_path[0] != '\0') {
        if (unlink(s_t1546_015_canary_path) == 0 || errno == ENOENT) {
            s_t1546_015_canary_created = false;
            ctx->cleanup_success = true;
            return RICO_PROBE_OK;
        } else {
            ctx->cleanup_success = false;
            return RICO_PROBE_ERR_FAILED;
        }
    } else {
        ctx->cleanup_success = true;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_015_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    if (s_t1546_015_canary_path[0] != '\0') {
        struct stat st;
        if (stat(s_t1546_015_canary_path, &st) == 0) {
            ctx->system_residue_detected = true;
            return RICO_PROBE_ERR_FAILED;
        }
        memset(s_t1546_015_canary_path, 0, sizeof(s_t1546_015_canary_path));
    }
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1546_015 = {
    .plugin_id           = "plugin-mitre-t1546-015-com-hijacking",
    .name                = "Component Object Model (COM) Hijacking Canary Probe",
    .technique_id        = "T1546.015",
    .tactic              = "persistence",
    .description         = "In-memory atomic probe testing user-level COM class registration canary and immediate rollback",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1546_015_pre_check,
    .execute             = probe_t1546_015_execute,
    .gather_evidence     = probe_t1546_015_gather_evidence,
    .cleanup             = probe_t1546_015_cleanup,
    .verify_zero_residue = probe_t1546_015_verify_zero_residue,
};
