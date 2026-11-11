/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1614 - System Location and Timezone Discovery Probe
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

#include "rico_probe.h"

static int probe_t1614_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1614_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
struct stat st_tz;
    bool localtime_present = (stat("/etc/localtime", &st_tz) == 0);
    const char *lang_env = getenv("LANG");
    bool has_lang = (lang_env != NULL && lang_env[0] != '\0');
    const char *verdict = localtime_present ? "LOCALE_TIMEZONE_DISCOVERED" : "MINIMAL_CONTAINER_LOCALE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"localtime_configured\":%s,\"lang_env_set\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             localtime_present ? "true" : "false", has_lang ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "System location and timezone discovery evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1614_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "system_locale_telemetry", "sys-timezone-locale", ctx->telemetry_json);
}

static int probe_t1614_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1614_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1614 = {
    .plugin_id           = "plugin-mitre-t1614-system-location",
    .name                = "System Location and Timezone Discovery Probe",
    .technique_id        = "T1614",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe collecting host timezone and locale configuration metadata without external calls",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1614_pre_check,
    .execute             = probe_t1614_execute,
    .gather_evidence     = probe_t1614_gather_evidence,
    .cleanup             = probe_t1614_cleanup,
    .verify_zero_residue = probe_t1614_verify_zero_residue,
};
