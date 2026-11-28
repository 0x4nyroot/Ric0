/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1560.003 - Archive Collected Data: Archive via Custom RLE-XOR Method Canary Probe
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

static void t1560_003_canary_path(char *buf, size_t cap) {
#if defined(_WIN32)
    const char *tmp = getenv("TEMP");
    snprintf(buf, cap, "%s\\rico_t1560_003_rle.bin", (tmp && tmp[0]) ? tmp : "C:\\Windows\\Temp");
#else
    snprintf(buf, cap, "/tmp/.rico_t1560_003_%ld.rle", (long)getpid());
#endif
}

static int probe_t1560_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1560_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/magic", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/mime.types", &p2_exists, &p2_blocked);

    static const uint8_t k_raw[16] = {'A','A','A','A','B','B','B','B','C','C','C','C','D','D','D','D'};
    uint8_t rle_buf[16];
    memset(rle_buf, 0, sizeof(rle_buf));
    size_t out_idx = 0, i = 0;
    while (i < sizeof(k_raw) && out_idx + 2 <= sizeof(rle_buf)) {
        uint8_t sym = k_raw[i], run = 1;
        while (i + run < sizeof(k_raw) && k_raw[i + run] == sym && run < 255) run++;
        rle_buf[out_idx++] = (uint8_t)(run ^ 0x3CU);
        rle_buf[out_idx++] = (uint8_t)(sym ^ 0xA5U);
        i += run;
    }

    char rpath[256] = {0};
    t1560_003_canary_path(rpath, sizeof(rpath));
    bool canary_written = false, canary_decoded_ok = false;
#if !defined(_WIN32)
    unlink(rpath);
    int fd = open(rpath, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd >= 0) {
        ssize_t nw = write(fd, rle_buf, out_idx);
        close(fd);
        canary_written = (nw == (ssize_t)out_idx);
    }
    if (canary_written) {
        FILE *fp = fopen(rpath, "rb");
        if (fp) {
            uint8_t disk[16] = {0};
            size_t nr = fread(disk, 1, out_idx, fp);
            fclose(fp);
            canary_decoded_ok = (nr == out_idx && (disk[0] ^ 0x3CU) == 4U && (disk[1] ^ 0xA5U) == 'A');
            rico_probe_secure_zero(disk, sizeof(disk));
        }
    }
    unlink(rpath);
#else
    FILE *fp = fopen(rpath, "wb");
    if (fp) {
        size_t nw = fwrite(rle_buf, 1, out_idx, fp);
        fclose(fp);
        canary_written = (nw == out_idx);
    }
    if (canary_written) {
        fp = fopen(rpath, "rb");
        if (fp) {
            uint8_t disk[16] = {0};
            size_t nr = fread(disk, 1, out_idx, fp);
            fclose(fp);
            canary_decoded_ok = (nr == out_idx && (disk[0] ^ 0x3CU) == 4U && (disk[1] ^ 0xA5U) == 'A');
            rico_probe_secure_zero(disk, sizeof(disk));
        }
    }
    remove(rpath);
#endif
    rico_probe_secure_zero(rle_buf, sizeof(rle_buf));

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked))
        ? "MIME_MAGIC_BOUNDARY_WRITABLE"
        : (canary_decoded_ok ? "CUSTOM_RLE_XOR_ARCHIVE_ROUNDTRIP_VERIFIED" : "CUSTOM_ARCHIVE_STAGE_BLOCKED");

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1560.003\",\"compressed_bytes\":%zu,"
             "\"canary_written\":%s,\"canary_decoded_verified\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             out_idx, canary_written ? "true" : "false", canary_decoded_ok ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1560.003 Custom RLE-XOR archive canary audit: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1560_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "archive_custom_rle_xor_canary", "t1560-003-archive-custom", ctx->telemetry_json);
}

static int probe_t1560_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char rpath[256] = {0};
    t1560_003_canary_path(rpath, sizeof(rpath));
    rico_probe_remove_canary_file(rpath);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1560_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char rpath[256] = {0};
    t1560_003_canary_path(rpath, sizeof(rpath));
#if !defined(_WIN32)
    ctx->system_residue_detected = (access(rpath, F_OK) == 0);
#else
    FILE *fp = fopen(rpath, "rb");
    if (fp) { fclose(fp); ctx->system_residue_detected = true; }
    else { ctx->system_residue_detected = false; }
#endif
    return ctx->system_residue_detected ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1560_003 = {
    .plugin_id           = "plugin-mitre-t1560-003-archive-custom",
    .name                = "Archive Collected Data: Archive via Custom RLE-XOR Method Canary Probe",
    .technique_id        = "T1560.003",
    .tactic              = "collection",
    .description         = "Atomic probe staging, verifying, and unlinking an obfuscated RLE-XOR archive canary file with zero residue while auditing /etc/magic and /etc/mime.types",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1560_003_pre_check,
    .execute             = probe_t1560_003_execute,
    .gather_evidence     = probe_t1560_003_gather_evidence,
    .cleanup             = probe_t1560_003_cleanup,
    .verify_zero_residue = probe_t1560_003_verify_zero_residue,
};
