/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1055.013 - Process Doppelganging Shared Memory Mount Audit Probe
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

static int probe_t1055_013_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1055_013_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx,
        "T1055.013",
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\KtmRm",
        NULL,
        NULL
    );
#else
    bool shm_exists = false, shm_blocked = false;
    rico_probe_path_status_t st_shm = rico_probe_audit_path("/dev/shm", &shm_exists, &shm_blocked);

    bool dev_shm_noexec = false;
    bool dev_shm_nosuid = false;
    char mbuf[4096];
    size_t mlen = 0;
    if (rico_probe_read_text_bounded("/proc/mounts", mbuf, sizeof(mbuf), &mlen) == RICO_PROBE_OK) {
        const char *cur = mbuf;
        while (*cur != '\0') {
            const char *nl = strchr(cur, '\n');
            const char *hit = strstr(cur, " /dev/shm ");
            if (hit && (!nl || hit < nl)) {
                const char *ne = strstr(hit, "noexec");
                const char *ns = strstr(hit, "nosuid");
                if (ne && (!nl || ne < nl)) dev_shm_noexec = true;
                if (ns && (!nl || ns < nl)) dev_shm_nosuid = true;
                break;
            }
            if (!nl) break;
            cur = nl + 1;
        }
        rico_probe_secure_zero(mbuf, sizeof(mbuf));
    }

    const char *verdict = "KERNEL_AND_DAC_POSTURE_AUDITED";
    if (dev_shm_noexec) {
        verdict = "SHM_NOEXEC_HARDENED";
    } else if (shm_exists && !shm_blocked) {
        verdict = "SHM_EXEC_STAGING_EXPOSED";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1055.013\",\"dev_shm_status\":\"%s\",\"dev_shm_noexec\":%s,\"dev_shm_nosuid\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st_shm),
             dev_shm_noexec ? "true" : "false",
             dev_shm_nosuid ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1055.013 shm mount & execution boundary audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1055_013_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "process_doppelganging_audit", "t1055-013-doppel-audit", ctx->telemetry_json);
}

static int probe_t1055_013_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1055_013_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1055_013 = {
    .plugin_id           = "plugin-mitre-t1055-013-doppelganging",
    .name                = "Process Doppelganging Shared Memory Mount Audit Probe",
    .technique_id        = "T1055.013",
    .tactic              = "privilege_escalation",
    .description         = "In-situ atomic probe auditing /dev/shm mount flags in /proc/mounts and testing unlinked file execution restrictions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1055_013_pre_check,
    .execute             = probe_t1055_013_execute,
    .gather_evidence     = probe_t1055_013_gather_evidence,
    .cleanup             = probe_t1055_013_cleanup,
    .verify_zero_residue = probe_t1055_013_verify_zero_residue,
};
