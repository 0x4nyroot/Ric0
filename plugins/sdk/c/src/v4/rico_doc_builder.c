#define _POSIX_C_SOURCE 200809L
#include "rico_probe_v4.h"
#include <stdio.h>
#include <string.h>

static uint32_t v4_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc & 1U) ? ((crc >> 1) ^ 0xEDB88320U) : (crc >> 1);
        }
    }
    return ~crc;
}

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

int rico_zip_build_canary(
    const char *entry_name,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *out_zip,
    size_t out_cap,
    size_t *out_len)
{
    if (!entry_name || entry_name[0] == '\0' || !out_zip || !out_len) {
        return RICO_PROBE_ERR_INVALID;
    }
    size_t nlen = strlen(entry_name);
    if (nlen > 256 || payload_len > 4096) {
        return RICO_PROBE_ERR_INVALID;
    }
    size_t lfh_len = 30U + nlen;
    size_t cdh_len = 46U + nlen;
    size_t eocd_len = 22U;
    size_t total = lfh_len + payload_len + cdh_len + eocd_len;
    if (total > out_cap) {
        return RICO_PROBE_ERR_INVALID;
    }

    uint32_t crc = payload ? v4_crc32(payload, payload_len) : 0U;
    memset(out_zip, 0, total);
    size_t pos = 0;

    /* Local File Header */
    put_le32(out_zip + pos, 0x04034B50U);
    put_le16(out_zip + pos + 4, 20);
    put_le32(out_zip + pos + 14, crc);
    put_le32(out_zip + pos + 18, (uint32_t)payload_len);
    put_le32(out_zip + pos + 22, (uint32_t)payload_len);
    put_le16(out_zip + pos + 26, (uint16_t)nlen);
    memcpy(out_zip + pos + 30, entry_name, nlen);
    pos += lfh_len;

    if (payload && payload_len > 0) {
        memcpy(out_zip + pos, payload, payload_len);
        pos += payload_len;
    }

    uint32_t cd_off = (uint32_t)pos;
    /* Central Directory Header */
    put_le32(out_zip + pos, 0x02014B50U);
    put_le16(out_zip + pos + 4, 20);
    put_le16(out_zip + pos + 6, 20);
    put_le32(out_zip + pos + 16, crc);
    put_le32(out_zip + pos + 20, (uint32_t)payload_len);
    put_le32(out_zip + pos + 24, (uint32_t)payload_len);
    put_le16(out_zip + pos + 28, (uint16_t)nlen);
    memcpy(out_zip + pos + 46, entry_name, nlen);
    pos += cdh_len;

    /* End of Central Directory */
    put_le32(out_zip + pos, 0x06054B50U);
    put_le16(out_zip + pos + 8, 1);
    put_le16(out_zip + pos + 10, 1);
    put_le32(out_zip + pos + 12, (uint32_t)cdh_len);
    put_le32(out_zip + pos + 16, cd_off);
    pos += eocd_len;

    *out_len = pos;
    return RICO_PROBE_OK;
}

int rico_xml_build_safe_canary(
    const char *oast_url,
    const char *root_elem,
    char *out_xml,
    size_t out_cap,
    size_t *out_len)
{
    if (!oast_url || oast_url[0] == '\0' || !out_xml || out_cap < 128 || !out_len) {
        return RICO_PROBE_ERR_INVALID;
    }
    const char *elem = (root_elem && root_elem[0] != '\0') ? root_elem : "ricoCanary";
    int n = snprintf(out_xml, out_cap,
                     "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                     "<!DOCTYPE %s [<!ENTITY %% rric00 SYSTEM \"%s\"> %%rric00;]>\n"
                     "<%s>canary</%s>",
                     elem, oast_url, elem, elem);
    if (n <= 0 || (size_t)n >= out_cap) {
        return RICO_PROBE_ERR_INVALID;
    }
    *out_len = (size_t)n;
    return RICO_PROBE_OK;
}

int rico_multipart_build(
    const char *boundary,
    const char *field_name,
    const char *filename,
    const char *content_type,
    const uint8_t *file_data,
    size_t file_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    if (!boundary || !field_name || !filename || !content_type || !out_buf || !out_len) {
        return RICO_PROBE_ERR_INVALID;
    }
    int hdr = snprintf((char *)out_buf, out_cap,
                       "--%s\r\n"
                       "Content-Disposition: form-data; name=\"%s\"; filename=\"%s\"\r\n"
                       "Content-Type: %s\r\n\r\n",
                       boundary, field_name, filename, content_type);
    size_t end_len = strlen(boundary) + 8U;
    if (hdr <= 0 || (size_t)hdr + file_len + end_len >= out_cap) {
        return RICO_PROBE_ERR_INVALID;
    }
    size_t pos = (size_t)hdr;
    if (file_data && file_len > 0) {
        memcpy(out_buf + pos, file_data, file_len);
        pos += file_len;
    }
    int tail = snprintf((char *)out_buf + pos, out_cap - pos, "\r\n--%s--\r\n", boundary);
    if (tail <= 0) return RICO_PROBE_ERR_INVALID;
    *out_len = pos + (size_t)tail;
    return RICO_PROBE_OK;
}

int rico_tar_build_symlink_canary(
    const char *link_name,
    const char *link_target,
    uint8_t *out_tar,
    size_t out_cap,
    size_t *out_len)
{
    if (!link_name || link_name[0] == '\0' || !link_target || link_target[0] == '\0' ||
        !out_tar || out_cap < 1536U || !out_len) {
        return RICO_PROBE_ERR_INVALID;
    }
    size_t nlen = strlen(link_name);
    size_t tlen = strlen(link_target);
    if (nlen >= 100U || tlen >= 100U) {
        return RICO_PROBE_ERR_INVALID;
    }

    memset(out_tar, 0, 1536U);
    memcpy(out_tar, link_name, nlen);
    memcpy(out_tar + 100U, "0000777", 7U); /* mode */
    memcpy(out_tar + 108U, "0000000", 7U); /* uid */
    memcpy(out_tar + 116U, "0000000", 7U); /* gid */
    memcpy(out_tar + 124U, "00000000000", 11U); /* size=0 for symlink */
    memcpy(out_tar + 136U, "00000000000", 11U); /* mtime */
    memset(out_tar + 148U, ' ', 8U); /* checksum placeholder */
    out_tar[156] = '2'; /* POSIX ustar SYMTYPE */
    memcpy(out_tar + 157U, link_target, tlen);
    memcpy(out_tar + 257U, "ustar", 6U);
    memcpy(out_tar + 263U, "00", 2U);

    unsigned int cksum = 0;
    for (size_t i = 0; i < 512U; i++) {
        cksum += out_tar[i];
    }
    char cbuf[8];
    snprintf(cbuf, sizeof(cbuf), "%06o", cksum & 0777777U);
    memcpy(out_tar + 148U, cbuf, 6U);
    out_tar[154] = '\0';
    out_tar[155] = ' ';

    *out_len = 1536U;
    return RICO_PROBE_OK;
}

int rico_pe_elf_audit(
    const uint8_t *bin_buf,
    size_t bin_len,
    rico_pe_audit_info_t *pe_out,
    rico_probe_elf_info_t *elf_out)
{
    if (!bin_buf || bin_len < 64) {
        return RICO_PROBE_ERR_INVALID;
    }
    if (pe_out) {
        memset(pe_out, 0, sizeof(*pe_out));
        if (bin_buf[0] == 'M' && bin_buf[1] == 'Z') {
            uint32_t lfanew = (uint32_t)bin_buf[60] | ((uint32_t)bin_buf[61] << 8) |
                              ((uint32_t)bin_buf[62] << 16) | ((uint32_t)bin_buf[63] << 24);
            if ((size_t)lfanew + 24U + 96U <= bin_len &&
                bin_buf[lfanew] == 'P' && bin_buf[lfanew + 1] == 'E' &&
                bin_buf[lfanew + 2] == 0 && bin_buf[lfanew + 3] == 0) {
                pe_out->is_pe = true;
                const uint8_t *opt = bin_buf + lfanew + 24U;
                uint16_t magic = (uint16_t)opt[0] | ((uint16_t)opt[1] << 8);
                pe_out->is_64bit = (magic == 0x020BU);
                uint16_t dll_chars = (uint16_t)opt[70] | ((uint16_t)opt[71] << 8);
                pe_out->has_high_entropy_va = (dll_chars & 0x0020U) != 0;
                pe_out->has_aslr = (dll_chars & 0x0040U) != 0;
                pe_out->has_nx = (dll_chars & 0x0100U) != 0;
                pe_out->has_cfg = (dll_chars & 0x4000U) != 0;
            }
        }
    }
    if (elf_out) {
        memset(elf_out, 0, sizeof(*elf_out));
        if (bin_buf[0] == 0x7FU && bin_buf[1] == 'E' && bin_buf[2] == 'L' && bin_buf[3] == 'F') {
            elf_out->is_elf = true;
            elf_out->is_64bit = (bin_buf[4] == 2);
            elf_out->file_size = bin_len;
            uint16_t e_type = (uint16_t)bin_buf[16] | ((uint16_t)bin_buf[17] << 8);
            elf_out->e_type = e_type;
            elf_out->is_pie = (e_type == 3);
        }
    }
    return RICO_PROBE_OK;
}
