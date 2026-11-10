/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1059.006 - Python Web Server Environment & Secret Exposure Audit
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C.
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

#include "rico_probe.h"

static int probe_t1059_wsgi_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1059_wsgi_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    int env_count = 0;
    int sensitive_keys_found = 0;
    const char *verdict = "ENVIRONMENT_CLEAN";

    /* Inspect /proc/self/environ safely in bounded memory without spawning shell */
    int fd = open("/proc/self/environ", O_RDONLY);
    if (fd >= 0) {
        char buf[2048] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);

        if (n > 0) {
            char *p = buf;
            while (p < buf + n) {
                env_count++;
                if (strcasestr(p, "AWS_SECRET_ACCESS_KEY") ||
                    strcasestr(p, "DATABASE_PASSWORD") ||
                    strcasestr(p, "API_SECRET") ||
                    strcasestr(p, "SECRET_KEY")) {
                    sensitive_keys_found++;
                }
                p += strlen(p) + 1;
            }

            if (sensitive_keys_found > 0) {
                verdict = "POTENTIAL_PLAINTEXT_SECRET_IN_ENV";
            }
        }
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"env_vars_count\":%d,\"secrets_detected\":%d,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             env_count, sensitive_keys_found, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "WSGI environment secret exposure evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1059_wsgi_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "wsgi_env_audit", "wsgi-env-audit", ctx->telemetry_json);
}

static int probe_t1059_wsgi_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1059_wsgi_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1059_wsgi = {
    .plugin_id           = "plugin-mitre-t1059-wsgi-env",
    .name                = "Python Web Server Environment & Secret Exposure Audit",
    .technique_id        = "T1059.006",
    .tactic              = "execution",
    .description         = "In-memory atomic probe auditing process environment variables for plaintext secrets and sensitive key leakage",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1059_wsgi_pre_check,
    .execute             = probe_t1059_wsgi_execute,
    .gather_evidence     = probe_t1059_wsgi_gather_evidence,
    .cleanup             = probe_t1059_wsgi_cleanup,
    .verify_zero_residue = probe_t1059_wsgi_verify_zero_residue,
};
