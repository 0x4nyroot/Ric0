/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1560.001 - Archive Collected Data: Archive via Utility TAR Canary Probe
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
#if !defined(_WIN32)
#include <unistd.h>
#include <fcntl.h>
#endif

#include "rico_probe.h"

static void t1560_001_canary_path(char *buf, size_t cap) {
#if defined(_WIN32)
    const char *tmp = getenv("TEMP");
    snprintf(buf, cap, "%s\\rico_t1560_001_canary.tar", (tmp && tmp[0]) ? tmp : "C:\\Windows\\Temp");
#else
    snprintf(buf, cap, "/tmp/.rico_t1560_001_%ld.tar", (long)getpid());
#endif
}

static int probe_t1560_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1560_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/dpkg/dpkg.cfg", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/alternatives/rmt", &p2_exists, &p2_blocked);

    static const char *const k_archivers[] = { "tar", "gzip", "zip", "7z", "xz" };
    char archiver_path[128] = {0};
    bool archiver_found = (rico_probe_check_bin_in_path(k_archivers, 5, archiver_path, sizeof(archiver_path)) == RICO_PROBE_OK);

    /* Build valid 1024-byte POSIX.1-1988 UStar TAR canary (512 header + 512 payload block) */
    uint8_t tar_blk[1024];
    memset(tar_blk, 0, sizeof(tar_blk));
    snprintf((char *)tar_blk, 100, "rico_t1560_001_canary.txt");
    snprintf((char *)(tar_blk + 100), 8, "0000600");
    snprintf((char *)(tar_blk + 124), 12, "00000000037");
    memset(tar_blk + 148, ' ', 8);
    tar_blk[156] = '0';
    memcpy(tar_blk + 257, "ustar", 5);
    memcpy(tar_blk + 263, "00", 2);
    unsigned int chksum = 0;
    for (size_t i = 0; i < 512; i++) {
        chksum += (unsigned int)tar_blk[i];
    }
    snprintf((char *)(tar_blk + 148), 8, "%06o", chksum);
    memcpy(tar_blk + 512, "RICO_T1560_001_TAR_ARCHIVE_CANARY", 33);

    char tar_path[256] = {0};
    t1560_001_canary_path(tar_path, sizeof(tar_path));

    bool canary_written = false, canary_verified = false;
#if !defined(_WIN32)
    unlink(tar_path);
    int fd = open(tar_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd >= 0) {
        ssize_t nw = write(fd, tar_blk, sizeof(tar_blk));
        close(fd);
        canary_written = (nw == (ssize_t)sizeof(tar_blk));
    }
    if (canary_written) {
        FILE *fp = fopen(tar_path, "rb");
        if (fp) {
            uint8_t verify[1024];
            size_t nr = fread(verify, 1, sizeof(verify), fp);
            fclose(fp);
            canary_verified = (nr == sizeof(verify) &&
                               memcmp(verify + 257, "ustar", 5) == 0 &&
                               memcmp(verify + 512, "RICO_T1560_001", 14) == 0);
            rico_probe_secure_zero(verify, sizeof(verify));
        }
    }
    unlink(tar_path);
#else
    FILE *fp = fopen(tar_path, "wb");
    if (fp) {
        size_t nw = fwrite(tar_blk, 1, sizeof(tar_blk), fp);
        fclose(fp);
        canary_written = (nw == sizeof(tar_blk));
    }
    if (canary_written) {
        fp = fopen(tar_path, "rb");
        if (fp) {
            uint8_t verify[1024];
            size_t nr = fread(verify, 1, sizeof(verify), fp);
            fclose(fp);
            canary_verified = (nr == sizeof(verify) && memcmp(verify + 257, "ustar", 5) == 0);
            rico_probe_secure_zero(verify, sizeof(verify));
        }
    }
    remove(tar_path);
#endif
    rico_probe_secure_zero(tar_blk, sizeof(tar_blk));

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "ARCHIVE_CONFIG_BOUNDARY_WRITABLE";
    } else if (canary_verified && archiver_found) {
        verdict = "ARCHIVE_UTILITY_AND_TAR_CANARY_VERIFIED";
    } else if (canary_verified) {
        verdict = "TAR_CANARY_DISK_ROUNDTRIP_VERIFIED";
    } else {
        verdict = "ARCHIVE_CANARY_WRITE_BLOCKED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1560.001\",\"archiver_in_path\":%s,\"archiver_path\":\"%s\","
             "\"tar_canary_written\":%s,\"tar_canary_verified\":%s,\"ustar_checksum\":%u,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             archiver_found ? "true" : "false", archiver_path,
             canary_written ? "true" : "false", canary_verified ? "true" : "false", chksum,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1560.001 Archive via utility audit (archiver=%s, tar_roundtrip=%s): %s",
             archiver_found ? archiver_path : "none", canary_verified ? "ok" : "blocked", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1560_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "archive_utility_tar_canary", "t1560-001-archive-utility", ctx->telemetry_json);
}

static int probe_t1560_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char tar_path[256] = {0};
    t1560_001_canary_path(tar_path, sizeof(tar_path));
    rico_probe_remove_canary_file(tar_path);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1560_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char tar_path[256] = {0};
    t1560_001_canary_path(tar_path, sizeof(tar_path));
#if !defined(_WIN32)
    ctx->system_residue_detected = (access(tar_path, F_OK) == 0);
#else
    FILE *fp = fopen(tar_path, "rb");
    if (fp) { fclose(fp); ctx->system_residue_detected = true; }
    else { ctx->system_residue_detected = false; }
#endif
    return ctx->system_residue_detected ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1560_001 = {
    .plugin_id           = "plugin-mitre-t1560-001-archive-utility",
    .name                = "Archive Collected Data: Archive via Utility TAR Header Canary Probe",
    .technique_id        = "T1560.001",
    .tactic              = "collection",
    .description         = "Atomic probe detecting archive utilities in PATH, staging/verifying/unlinking an ephemeral UStar TAR canary file with zero residue, and auditing dpkg/rmt ACLs",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1560_001_pre_check,
    .execute             = probe_t1560_001_execute,
    .gather_evidence     = probe_t1560_001_gather_evidence,
    .cleanup             = probe_t1560_001_cleanup,
    .verify_zero_residue = probe_t1560_001_verify_zero_residue,
};
