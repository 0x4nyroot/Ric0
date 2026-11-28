/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.003 - Obfuscated Files or Information: Steganography PNG & Boundary Probe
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

static void t1027_003_canary_path(char *buf, size_t cap) {
#if defined(_WIN32)
    const char *tmp = getenv("TEMP");
    snprintf(buf, cap, "%s\\rico_t1027_003_stego.png", (tmp && tmp[0]) ? tmp : "C:\\Windows\\Temp");
#else
    snprintf(buf, cap, "/tmp/.rico_t1027_003_%ld.png", (long)getpid());
#endif
}

static bool t1027_003_parse_png_bounds(const uint8_t *buf, size_t len, bool *valid_png, size_t *iend_end_out, size_t *trailing_out) {
    *valid_png = false;
    *iend_end_out = 0;
    *trailing_out = 0;
    static const uint8_t k_png_sig[8] = { 0x89U, 'P', 'N', 'G', 0x0DU, 0x0AU, 0x1AU, 0x0AU };
    if (!buf || len < 33 || memcmp(buf, k_png_sig, 8) != 0) return false;

    *valid_png = true;
    size_t pos = 8;
    while (pos + 12 <= len) {
        uint32_t clen = ((uint32_t)buf[pos] << 24U) | ((uint32_t)buf[pos + 1] << 16U) |
                        ((uint32_t)buf[pos + 2] << 8U) | (uint32_t)buf[pos + 3];
        const uint8_t *ctype = buf + pos + 4;
        if ((uint64_t)pos + 12ULL + (uint64_t)clen > (uint64_t)len) break;
        size_t next = pos + 12U + (size_t)clen;
        if (memcmp(ctype, "IEND", 4) == 0) {
            *iend_end_out = next;
            *trailing_out = len - next;
            return true;
        }
        pos = next;
    }
    return true;
}

static int probe_t1027_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/mime.types", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/usr/share/pixmaps", &p2_exists, &p2_blocked);

    static const char *const k_stego_tools[] = { "steghide", "exiftool", "binwalk" };
    char tool_path[128] = {0};
    bool stego_tool_found = (rico_probe_check_bin_in_path(k_stego_tools, 3, tool_path, sizeof(tool_path)) == RICO_PROBE_OK);

    int pixmap_files = 0, pixmap_writable = 0;
    (void)rico_probe_scan_dir_directive("/usr/share/pixmaps", NULL, &pixmap_files, &pixmap_writable, NULL, NULL, 0);

    /* Stage minimal 1x1 transparent PNG + 16-byte LSB-safe trailing canary marker, inspect IEND overlay, then unlink */
    static const uint8_t k_min_png[] = {
        0x89U, 'P', 'N', 'G', 0x0DU, 0x0AU, 0x1AU, 0x0AU,
        0x00U, 0x00U, 0x00U, 0x0DU, 'I', 'H', 'D', 'R',
        0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x01U, 0x08U, 0x06U, 0x00U, 0x00U, 0x00U,
        0x1FU, 0x15U, 0xC4U, 0x89U,
        0x00U, 0x00U, 0x00U, 0x0AU, 'I', 'D', 'A', 'T',
        0x78U, 0x9CU, 0x63U, 0x00U, 0x01U, 0x00U, 0x00U, 0x05U, 0x00U, 0x01U,
        0x0DU, 0x0AU, 0x2DU, 0xB4U,
        0x00U, 0x00U, 0x00U, 0x00U, 'I', 'E', 'N', 'D', 0xAEU, 0x42U, 0x60U, 0x82U,
        'R', 'I', 'C', 'O', '_', 'S', 'T', 'E', 'G', 'O', '_', 'T', 'R', 'A', 'I', 'L'
    };

    char custom_img[256] = {0};
    (void)rico_probe_param_get_str(ctx->params_json, "target_path", custom_img, sizeof(custom_img), "");

    bool canary_roundtrip_ok = false;
    bool inspected_valid_png = false;
    size_t iend_offset = 0, trailing_bytes = 0;

    if (custom_img[0] != '\0') {
        FILE *fp = fopen(custom_img, "rb");
        if (fp) {
            uint8_t img_buf[4096];
            size_t nr = fread(img_buf, 1, sizeof(img_buf), fp);
            fclose(fp);
            (void)t1027_003_parse_png_bounds(img_buf, nr, &inspected_valid_png, &iend_offset, &trailing_bytes);
            rico_probe_secure_zero(img_buf, sizeof(img_buf));
        }
    } else {
        char png_path[256] = {0};
        t1027_003_canary_path(png_path, sizeof(png_path));
        bool written = false;
#if !defined(_WIN32)
        unlink(png_path);
        int fd = open(png_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd >= 0) {
            ssize_t nw = write(fd, k_min_png, sizeof(k_min_png));
            close(fd);
            written = (nw == (ssize_t)sizeof(k_min_png));
        }
#else
        FILE *fpw = fopen(png_path, "wb");
        if (fpw) {
            size_t nw = fwrite(k_min_png, 1, sizeof(k_min_png), fpw);
            fclose(fpw);
            written = (nw == sizeof(k_min_png));
        }
#endif
        if (written) {
            FILE *fpr = fopen(png_path, "rb");
            if (fpr) {
                uint8_t verify[256];
                size_t nr = fread(verify, 1, sizeof(verify), fpr);
                fclose(fpr);
                (void)t1027_003_parse_png_bounds(verify, nr, &inspected_valid_png, &iend_offset, &trailing_bytes);
                canary_roundtrip_ok = (inspected_valid_png && trailing_bytes == 16U);
                rico_probe_secure_zero(verify, sizeof(verify));
            }
        }
        rico_probe_remove_canary_file(png_path);
    }

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || pixmap_writable > 0) {
        verdict = "IMAGE_CARRIER_DIRECTORY_WRITABLE";
    } else if (custom_img[0] != '\0') {
        verdict = (inspected_valid_png && trailing_bytes > 0)
            ? "PNG_POST_IEND_STEGANOGRAPHIC_OVERLAY_DETECTED"
            : (inspected_valid_png ? "PNG_IEND_BOUNDS_CLEAN" : "TARGET_NOT_VALID_PNG");
    } else if (canary_roundtrip_ok) {
        verdict = "PNG_IEND_STEGANOGRAPHY_CANARY_VERIFIED";
    } else {
        verdict = "STEGANOGRAPHY_CANARY_STAGE_BLOCKED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.003\",\"png_header_valid\":%s,\"png_iend_offset\":%zu,"
             "\"png_trailing_bytes\":%zu,\"canary_roundtrip_verified\":%s,"
             "\"pixmap_files\":%d,\"pixmap_writable\":%d,\"stego_tool_in_path\":%s,\"stego_tool\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             inspected_valid_png ? "true" : "false", iend_offset, trailing_bytes,
             canary_roundtrip_ok ? "true" : "false",
             pixmap_files, pixmap_writable, stego_tool_found ? "true" : "false", tool_path,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1027.003 PNG chunk & stego canary audit (iend=%zu, trailing=%zu): %s",
             iend_offset, trailing_bytes, verdict);
    return RICO_PROBE_OK;
}

static int probe_t1027_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "lsb_steganography_canary", "t1027-003-steganography", ctx->telemetry_json);
}

static int probe_t1027_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char png_path[256] = {0};
    t1027_003_canary_path(png_path, sizeof(png_path));
    rico_probe_remove_canary_file(png_path);
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char png_path[256] = {0};
    t1027_003_canary_path(png_path, sizeof(png_path));
#if !defined(_WIN32)
    ctx->system_residue_detected = (access(png_path, F_OK) == 0);
#else
    FILE *fp = fopen(png_path, "rb");
    if (fp) { fclose(fp); ctx->system_residue_detected = true; }
    else { ctx->system_residue_detected = false; }
#endif
    return ctx->system_residue_detected ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_003 = {
    .plugin_id           = "plugin-mitre-t1027-003-steganography",
    .name                = "Obfuscated Files or Information: Steganography Canary Probe",
    .technique_id        = "T1027.003",
    .tactic              = "defense_evasion",
    .description         = "Atomic probe parsing PNG IHDR/IDAT/IEND chunk boundaries for trailing hidden payloads, auditing /usr/share/pixmaps ACLs, and testing an ephemeral PNG canary roundtrip",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_003_pre_check,
    .execute             = probe_t1027_003_execute,
    .gather_evidence     = probe_t1027_003_gather_evidence,
    .cleanup             = probe_t1027_003_cleanup,
    .verify_zero_residue = probe_t1027_003_verify_zero_residue,
};
