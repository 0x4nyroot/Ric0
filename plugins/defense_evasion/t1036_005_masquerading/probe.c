/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1036.005 - Process Executable Symlink Ground-Truth Audit Probe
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
#include <stdbool.h>
#include <libgen.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "rico_probe.h"

static int probe_t1036_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1036_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char exe_path[256] = {0};
    DWORD link_len = GetModuleFileNameA(NULL, exe_path, sizeof(exe_path) - 1);
    bool exe_resolved = (link_len > 0);
    char comm[64] = {0};
    if (exe_resolved) {
        const char *slash = strrchr(exe_path, '\\');
        const char *fslash = strrchr(exe_path, '/');
        const char *win_base = (slash && (!fslash || slash > fslash)) ? slash : fslash;
        snprintf(comm, sizeof(comm), "%s", win_base ? win_base + 1 : exe_path);
    }
#else
    char exe_path[256] = {0};
    ssize_t link_len = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
    bool exe_resolved = (link_len > 0);
    if (link_len > 0) exe_path[link_len] = '\0';

    char comm[64] = {0};
    int comm_fd = open("/proc/self/comm", O_RDONLY);
    if (comm_fd >= 0) {
        ssize_t r = read(comm_fd, comm, sizeof(comm) - 1);
        if (r > 0) {
            comm[r] = '\0';
            char *nl = strchr(comm, '\n');
            if (nl) *nl = '\0';
        }
        close(comm_fd);
    }
#endif

    char exe_copy[256];
    strncpy(exe_copy, exe_path, sizeof(exe_copy) - 1);
    exe_copy[sizeof(exe_copy) - 1] = '\0';
    const char *exe_base = basename(exe_copy);

    bool name_matches = false;
    if (comm[0] != '\0' && exe_base && exe_base[0] != '\0') {
        name_matches = (strncmp(comm, exe_base, 15) == 0);
    }

    bool suspicious_path = false;
    if (strncmp(exe_path, "/tmp", 4) == 0 ||
        strncmp(exe_path, "/dev/shm", 8) == 0 ||
        strncmp(exe_path, "/var/tmp", 8) == 0) {
        suspicious_path = true;
    }

    const char *verdict;
    if (!exe_resolved) {
        verdict = "PROC_EXE_UNRESOLVED";
    } else if (suspicious_path) {
        verdict = "PROC_EXECUTING_FROM_UNTRUSTED_PATH";
    } else if (!name_matches) {
        verdict = "PROC_COMM_SPOOFING_DETECTED";
    } else {
        verdict = "PROC_COMM_INTEGRITY_VERIFIED";
    }

    char safe_exe[512] = {0};
    rico_probe_json_escape(exe_path, strlen(exe_path), safe_exe, sizeof(safe_exe));

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"proc_self_exe\":\"%s\",\"comm\":\"%s\",\"name_consistent\":%s,\"suspicious_path\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             safe_exe, comm, name_matches ? "true" : "false", suspicious_path ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Process masquerading ground-truth symlink evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1036_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "process_masquerade_canary", "proc-self-exe-link", ctx->telemetry_json);
}

static int probe_t1036_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1036_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1036_005 = {
    .plugin_id           = "plugin-mitre-t1036-005-proc-masquerade",
    .name                = "Process Executable Symlink Ground-Truth Audit Probe",
    .technique_id        = "T1036.005",
    .tactic              = "defense_evasion",
    .description         = "Audits /proc/self/exe symlink ground truth, process comm consistency, and untrusted execution paths",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1036_005_pre_check,
    .execute             = probe_t1036_005_execute,
    .gather_evidence     = probe_t1036_005_gather_evidence,
    .cleanup             = probe_t1036_005_cleanup,
    .verify_zero_residue = probe_t1036_005_verify_zero_residue,
};
