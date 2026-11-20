/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1560.002 - Archive Collected Data: Archive via Library RFC1950 Zlib Canary Probe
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

static void t1560_002_canary_path(char *buf, size_t cap) {
#if defined(_WIN32)
    const char *tmp = getenv("TEMP");
    snprintf(buf, cap, "%s\\rico_t1560_002_canary.zlib", (tmp && tmp[0]) ? tmp : "C:\\Windows\\Temp");
#else
    snprintf(buf, cap, "/tmp/.rico_t1560_002_%ld.zlib", (long)getpid());
#endif
}

static int probe_t1560_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1560_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/ld.so.conf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/ld.so.cache", &p2_exists, &p2_blocked);

    static const char *const k_libz_paths[] = {
        "/lib/x86_64-linux-gnu/libz.so.1", "/usr/lib/x86_64-linux-gnu/libz.so.1",
        "/lib/libz.so.1", "/usr/lib/libz.so.1"
    };
    char libz_found_path[128] = {0};
    bool libz_present = (rico_probe_check_bin_in_path(k_libz_paths, 4, libz_found_path, sizeof(libz_found_path)) == RICO_PROBE_OK);
    if (!libz_present) {
        bool ex = false, blk = true;
        for (size_t i = 0; i < 4; i++) {
            (void)rico_probe_audit_path(k_libz_paths[i], &ex, &blk);
            if (ex) {
                libz_present = true;
                snprintf(libz_found_path, sizeof(libz_found_path), "%s", k_libz_paths[i]);
                break;
            }
        }
    }

    /* Stored-block valid RFC 1950 zlib stream carrying a 16-byte canary payload + Adler-32 trailer */
    uint8_t zlib_stream[27];
    zlib_stream[0] = 0x78U;
    zlib_stream[1] = 0x9CU;
    zlib_stream[2] = 0x01U; /* BFINAL=1, BTYPE=00 (uncompressed DEFLATE block) */
    zlib_stream[3] = 16U;
    zlib_stream[4] = 0U;
    zlib_stream[5] = (uint8_t)~16U;
    zlib_stream[6] = (uint8_t)~0U;
    memcpy(zlib_stream + 7, "RICO_ZLIB_CANARY", 16);
    uint32_t s1 = 1U, s2 = 0U;
    for (size_t i = 0; i < 16; i++) {
        s1 = (s1 + zlib_stream[7 + i]) % 65521U;
        s2 = (s2 + s1) % 65521U;
    }
    uint32_t adler32 = (s2 << 16) | s1;
    zlib_stream[23] = (uint8_t)((adler32 >> 24) & 0xFFU);
    zlib_stream[24] = (uint8_t)((adler32 >> 16) & 0xFFU);
    zlib_stream[25] = (uint8_t)((adler32 >> 8) & 0xFFU);
    zlib_stream[26] = (uint8_t)(adler32 & 0xFFU);

    char zpath[256] = {0};
    t1560_002_canary_path(zpath, sizeof(zpath));
    bool canary_written = false, canary_verified = false;
#if !defined(_WIN32)
    unlink(zpath);
    int fd = open(zpath, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd >= 0) {
        ssize_t nw = write(fd, zlib_stream, sizeof(zlib_stream));
        close(fd);
        canary_written = (nw == (ssize_t)sizeof(zlib_stream));
    }
    if (canary_written) {
        FILE *fp = fopen(zpath, "rb");
        if (fp) {
            uint8_t verify[27];
            size_t nr = fread(verify, 1, sizeof(verify), fp);
            fclose(fp);
            canary_verified = (nr == sizeof(verify) &&
                               (((unsigned int)verify[0] * 256U + (unsigned int)verify[1]) % 31U == 0U) &&
                               memcmp(verify + 7, "RICO_ZLIB_CANARY", 16) == 0);
            rico_probe_secure_zero(verify, sizeof(verify));
        }
    }
    unlink(zpath);
#else
    FILE *fp = fopen(zpath, "wb");
    if (fp) {
        size_t nw = fwrite(zlib_stream, 1, sizeof(zlib_stream), fp);
        fclose(fp);
        canary_written = (nw == sizeof(zlib_stream));
    }
    if (canary_written) {
        fp = fopen(zpath, "rb");
        if (fp) {
            uint8_t verify[27];
            size_t nr = fread(verify, 1, sizeof(verify), fp);
            fclose(fp);
            canary_verified = (nr == sizeof(verify) && memcmp(verify + 7, "RICO_ZLIB_CANARY", 16) == 0);
            rico_probe_secure_zero(verify, sizeof(verify));
        }
    }
    remove(zpath);
#endif
    rico_probe_secure_zero(zlib_stream, sizeof(zlib_stream));

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "LD_SO_LIBRARY_BOUNDARY_WRITABLE";
    } else if (canary_verified) {
        verdict = "RFC1950_ZLIB_CANARY_DISK_ROUNDTRIP_VERIFIED";
    } else {
        verdict = "ZLIB_CANARY_STAGE_BLOCKED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1560.002\",\"libz_present\":%s,\"libz_path\":\"%s\","
             "\"zlib_canary_written\":%s,\"zlib_canary_verified\":%s,\"adler32\":%u,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             libz_present ? "true" : "false", libz_found_path,
             canary_written ? "true" : "false", canary_verified ? "true" : "false", (unsigned int)adler32,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1560.002 Zlib library archive canary audit (libz=%s, roundtrip=%s): %s",
             libz_present ? "yes" : "no", canary_verified ? "ok" : "blocked", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1560_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "archive_library_zlib_canary", "t1560-002-archive-library", ctx->telemetry_json);
}

static int probe_t1560_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char zpath[256] = {0};
    t1560_002_canary_path(zpath, sizeof(zpath));
    rico_probe_remove_canary_file(zpath);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1560_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char zpath[256] = {0};
    t1560_002_canary_path(zpath, sizeof(zpath));
#if !defined(_WIN32)
    ctx->system_residue_detected = (access(zpath, F_OK) == 0);
#else
    FILE *fp = fopen(zpath, "rb");
    if (fp) { fclose(fp); ctx->system_residue_detected = true; }
    else { ctx->system_residue_detected = false; }
#endif
    return ctx->system_residue_detected ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1560_002 = {
    .plugin_id           = "plugin-mitre-t1560-002-archive-library",
    .name                = "Archive Collected Data: Archive via Library RFC1950 Zlib Canary Probe",
    .technique_id        = "T1560.002",
    .tactic              = "collection",
    .description         = "Atomic probe probing host libz availability, staging/verifying/unlinking a valid RFC 1950 zlib stream canary file with Adler-32 trailer, and auditing ld.so ACLs",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1560_002_pre_check,
    .execute             = probe_t1560_002_execute,
    .gather_evidence     = probe_t1560_002_gather_evidence,
    .cleanup             = probe_t1560_002_cleanup,
    .verify_zero_residue = probe_t1560_002_verify_zero_residue,
};
