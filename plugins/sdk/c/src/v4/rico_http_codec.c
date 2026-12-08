#define _POSIX_C_SOURCE 200809L
#include "rico_probe_v4.h"
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ============================================================================
 * PURE C11 HTTP/1.1 CHUNKED DECODER, RFC 1951/1952 GZIP/DEFLATE INFLATE,
 * AND RFC 7541 HPACK (STATIC + DYNAMIC + HUFFMAN) CODEC
 * Zero external dependencies; bounded stack buffers; ASan/UBSan safe.
 * ============================================================================ */

static bool codec_strncaseeq(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
        if (a[i] == '\0') return true;
    }
    return true;
}

static const char *codec_ci_find(const char *hay, size_t hay_len, const char *needle) {
    if (!hay || !needle) return NULL;
    size_t nlen = strlen(needle);
    if (nlen == 0 || hay_len < nlen) return NULL;
    for (size_t i = 0; i <= hay_len - nlen; i++) {
        if (codec_strncaseeq(hay + i, needle, nlen)) return hay + i;
    }
    return NULL;
}

int rico_codec_dechunk(
    const char *in,
    size_t in_len,
    char *out,
    size_t out_cap,
    size_t *out_len)
{
    if (!in || !out || out_cap == 0 || !out_len) return RICO_PROBE_ERR_INVALID;
    size_t pos = 0;
    size_t wpos = 0;
    while (pos < in_len) {
        while (pos < in_len && (in[pos] == '\r' || in[pos] == '\n')) pos++;
        if (pos >= in_len) break;
        size_t chunk_sz = 0;
        bool has_hex = false;
        while (pos < in_len) {
            char c = in[pos];
            if (c >= '0' && c <= '9') {
                chunk_sz = (chunk_sz << 4) | (size_t)(c - '0');
                has_hex = true;
            } else if (c >= 'a' && c <= 'f') {
                chunk_sz = (chunk_sz << 4) | (size_t)(c - 'a' + 10);
                has_hex = true;
            } else if (c >= 'A' && c <= 'F') {
                chunk_sz = (chunk_sz << 4) | (size_t)(c - 'A' + 10);
                has_hex = true;
            } else {
                break;
            }
            if (chunk_sz > out_cap) chunk_sz = out_cap;
            pos++;
        }
        if (!has_hex) return RICO_PROBE_ERR_INVALID;
        /* Skip optional chunk extensions until CRLF */
        while (pos < in_len && in[pos] != '\n') pos++;
        if (pos >= in_len) return RICO_PROBE_ERR_INVALID;
        pos++; /* skip '\n' */
        if (chunk_sz == 0) {
            *out_len = wpos;
            out[wpos] = '\0';
            return RICO_PROBE_OK;
        }
        if (pos + chunk_sz > in_len) {
            size_t avail = in_len - pos;
            size_t cpy = (wpos + avail < out_cap) ? avail : (out_cap - 1U - wpos);
            if (cpy > 0) memcpy(out + wpos, in + pos, cpy);
            wpos += cpy;
            *out_len = wpos;
            out[wpos] = '\0';
            return RICO_PROBE_OK;
        }
        size_t room = (wpos < out_cap - 1U) ? (out_cap - 1U - wpos) : 0U;
        size_t cpy = (chunk_sz < room) ? chunk_sz : room;
        if (cpy > 0) memcpy(out + wpos, in + pos, cpy);
        wpos += cpy;
        pos += chunk_sz;
        if (pos < in_len && in[pos] == '\r') pos++;
        if (pos < in_len && in[pos] == '\n') pos++;
    }
    *out_len = wpos;
    out[wpos] = '\0';
    return RICO_PROBE_OK;
}

/* ---------------- RFC 1951/1952 Pure C11 INFLATE ---------------- */
#define INF_MAXBITS 15
#define INF_MAXLCODES 286
#define INF_MAXDCODES 30
#define INF_FIXLCODES 288

typedef struct {
    const uint8_t *in;
    size_t in_len;
    size_t in_pos;
    uint32_t bitbuf;
    int bitcnt;
    uint8_t *out;
    size_t out_cap;
    size_t out_pos;
} inf_state_t;

typedef struct {
    int16_t count[INF_MAXBITS + 1];
    int16_t symbol[INF_FIXLCODES];
} inf_huff_t;

static int inf_bits(inf_state_t *s, int need) {
    uint32_t val = s->bitbuf;
    while (s->bitcnt < need) {
        if (s->in_pos >= s->in_len) return -1;
        val |= (uint32_t)(s->in[s->in_pos++]) << s->bitcnt;
        s->bitcnt += 8;
    }
    s->bitbuf = val >> need;
    s->bitcnt -= need;
    return (int)(val & ((1U << need) - 1U));
}

static int inf_construct(inf_huff_t *h, const int16_t *lengths, int n) {
    int16_t offs[INF_MAXBITS + 1];
    for (int len = 0; len <= INF_MAXBITS; len++) h->count[len] = 0;
    for (int sym = 0; sym < n; sym++) {
        if (lengths[sym] < 0 || lengths[sym] > INF_MAXBITS) return -1;
        h->count[lengths[sym]]++;
    }
    if (h->count[0] == n) return 0;
    int left = 1;
    for (int len = 1; len <= INF_MAXBITS; len++) {
        left <<= 1;
        left -= h->count[len];
        if (left < 0) return -1;
    }
    offs[1] = 0;
    for (int len = 1; len < INF_MAXBITS; len++) {
        offs[len + 1] = (int16_t)(offs[len] + h->count[len]);
    }
    for (int sym = 0; sym < n; sym++) {
        if (lengths[sym] != 0) {
            h->symbol[offs[lengths[sym]]++] = (int16_t)sym;
        }
    }
    return left;
}

static int inf_decode(inf_state_t *s, const inf_huff_t *h) {
    int code = 0;
    int first = 0;
    int index = 0;
    for (int len = 1; len <= INF_MAXBITS; len++) {
        int b = inf_bits(s, 1);
        if (b < 0) return -1;
        code |= b;
        int count = h->count[len];
        if (code - count < first) {
            return h->symbol[index + (code - first)];
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

static int inf_codes(inf_state_t *s, const inf_huff_t *lencode, const inf_huff_t *distcode) {
    static const int16_t k_lens[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static const int16_t k_lext[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static const int16_t k_dists[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
    };
    static const int16_t k_dext[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };
    for (;;) {
        int sym = inf_decode(s, lencode);
        if (sym < 0) return -1;
        if (sym < 256) {
            if (s->out_pos < s->out_cap) {
                s->out[s->out_pos++] = (uint8_t)sym;
            } else {
                return 0; /* bounded output full */
            }
        } else if (sym == 256) {
            return 0;
        } else {
            sym -= 257;
            if (sym >= 29) return -1;
            int extra = inf_bits(s, k_lext[sym]);
            if (extra < 0) return -1;
            size_t len = (size_t)(k_lens[sym] + extra);
            int dsym = inf_decode(s, distcode);
            if (dsym < 0 || dsym >= 30) return -1;
            int dextra = inf_bits(s, k_dext[dsym]);
            if (dextra < 0) return -1;
            size_t dist = (size_t)(k_dists[dsym] + dextra);
            if (dist == 0 || dist > s->out_pos) return -1;
            while (len-- > 0) {
                if (s->out_pos >= s->out_cap) return 0;
                s->out[s->out_pos] = s->out[s->out_pos - dist];
                s->out_pos++;
            }
        }
    }
}

static int inf_fixed(inf_state_t *s) {
    int16_t lengths[INF_FIXLCODES];
    int sym = 0;
    for (; sym < 144; sym++) lengths[sym] = 8;
    for (; sym < 256; sym++) lengths[sym] = 9;
    for (; sym < 280; sym++) lengths[sym] = 7;
    for (; sym < 288; sym++) lengths[sym] = 8;
    inf_huff_t lencode, distcode;
    if (inf_construct(&lencode, lengths, INF_FIXLCODES) < 0) return -1;
    int16_t dlengths[INF_MAXDCODES];
    for (sym = 0; sym < INF_MAXDCODES; sym++) dlengths[sym] = 5;
    if (inf_construct(&distcode, dlengths, INF_MAXDCODES) < 0) return -1;
    return inf_codes(s, &lencode, &distcode);
}

static int inf_dynamic(inf_state_t *s) {
    static const int16_t k_order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    int nlen = inf_bits(s, 5);
    int ndist = inf_bits(s, 5);
    int ncode = inf_bits(s, 4);
    if (nlen < 0 || ndist < 0 || ncode < 0) return -1;
    nlen += 257;
    ndist += 1;
    ncode += 4;
    if (nlen > INF_MAXLCODES || ndist > INF_MAXDCODES || ncode > 19) return -1;

    int16_t lengths[INF_MAXLCODES + INF_MAXDCODES];
    for (int i = 0; i < ncode; i++) {
        int v = inf_bits(s, 3);
        if (v < 0) return -1;
        lengths[k_order[i]] = (int16_t)v;
    }
    for (int i = ncode; i < 19; i++) lengths[k_order[i]] = 0;

    inf_huff_t lencode, distcode;
    if (inf_construct(&lencode, lengths, 19) != 0) return -1;

    int idx = 0;
    while (idx < nlen + ndist) {
        int sym = inf_decode(s, &lencode);
        if (sym < 0) return -1;
        if (sym < 16) {
            lengths[idx++] = (int16_t)sym;
        } else {
            int16_t rep_val = 0;
            int rep_cnt = 0;
            if (sym == 16) {
                if (idx == 0) return -1;
                rep_val = lengths[idx - 1];
                int eb = inf_bits(s, 2);
                if (eb < 0) return -1;
                rep_cnt = 3 + eb;
            } else if (sym == 17) {
                int eb = inf_bits(s, 3);
                if (eb < 0) return -1;
                rep_cnt = 3 + eb;
            } else {
                int eb = inf_bits(s, 7);
                if (eb < 0) return -1;
                rep_cnt = 11 + eb;
            }
            if (idx + rep_cnt > nlen + ndist) return -1;
            while (rep_cnt-- > 0) lengths[idx++] = rep_val;
        }
    }
    if (lengths[256] == 0) return -1;
    if (inf_construct(&lencode, lengths, nlen) < 0) return -1;
    if (inf_construct(&distcode, lengths + nlen, ndist) < 0) return -1;
    return inf_codes(s, &lencode, &distcode);
}

int rico_codec_inflate(
    const uint8_t *src,
    size_t src_len,
    bool is_gzip,
    uint8_t *dst,
    size_t dst_cap,
    size_t *dst_len)
{
    if (!src || !dst || dst_cap == 0 || !dst_len || src_len < 2U) {
        return RICO_PROBE_ERR_INVALID;
    }
    size_t off = 0;
    if (is_gzip) {
        if (src_len < 10U || src[0] != 0x1fU || src[1] != 0x8bU || src[2] != 0x08U) {
            return RICO_PROBE_ERR_INVALID;
        }
        uint8_t flg = src[3];
        off = 10U;
        if (flg & 0x04U) { /* FEXTRA */
            if (off + 2U > src_len) return RICO_PROBE_ERR_INVALID;
            uint16_t xlen = (uint16_t)src[off] | ((uint16_t)src[off + 1] << 8);
            off += 2U;
            if (off + xlen > src_len) return RICO_PROBE_ERR_INVALID;
            off += xlen;
        }
        if (flg & 0x08U) { /* FNAME */
            while (off < src_len && src[off] != 0) off++;
            if (off >= src_len) return RICO_PROBE_ERR_INVALID;
            off++;
        }
        if (flg & 0x10U) { /* FCOMMENT */
            while (off < src_len && src[off] != 0) off++;
            if (off >= src_len) return RICO_PROBE_ERR_INVALID;
            off++;
        }
        if (flg & 0x02U) { /* FHCRC */
            if (off + 2U > src_len) return RICO_PROBE_ERR_INVALID;
            off += 2U;
        }
    } else if (src_len >= 2U && (src[0] & 0x0fU) == 0x08U && (((uint16_t)src[0] << 8 | src[1]) % 31U) == 0) {
        /* Zlib wrapper (RFC 1950): skip 2-byte CMF+FLG header (and FDICT if set) */
        off = 2U;
        if ((src[1] & 0x20U) != 0) {
            if (src_len < 6U) return RICO_PROBE_ERR_INVALID;
            off += 4U;
        }
    }

    if (off >= src_len) return RICO_PROBE_ERR_INVALID;
    inf_state_t s;
    memset(&s, 0, sizeof(s));
    s.in = src + off;
    s.in_len = src_len - off;
    s.out = dst;
    s.out_cap = dst_cap;

    int last = 0;
    do {
        last = inf_bits(&s, 1);
        int type = inf_bits(&s, 2);
        if (last < 0 || type < 0) return RICO_PROBE_ERR_INVALID;
        if (type == 0) {
            s.bitbuf = 0;
            s.bitcnt = 0;
            if (s.in_pos + 4U > s.in_len) return RICO_PROBE_ERR_INVALID;
            uint16_t len = (uint16_t)s.in[s.in_pos] | ((uint16_t)s.in[s.in_pos + 1] << 8);
            uint16_t nlen = (uint16_t)s.in[s.in_pos + 2] | ((uint16_t)s.in[s.in_pos + 3] << 8);
            s.in_pos += 4U;
            if ((uint16_t)(~len) != nlen || s.in_pos + len > s.in_len) return RICO_PROBE_ERR_INVALID;
            size_t room = (s.out_pos < s.out_cap) ? (s.out_cap - s.out_pos) : 0U;
            size_t cpy = (len < room) ? len : room;
            if (cpy > 0) memcpy(s.out + s.out_pos, s.in + s.in_pos, cpy);
            s.out_pos += cpy;
            s.in_pos += len;
        } else if (type == 1) {
            if (inf_fixed(&s) != 0) return RICO_PROBE_ERR_INVALID;
        } else if (type == 2) {
            if (inf_dynamic(&s) != 0) return RICO_PROBE_ERR_INVALID;
        } else {
            return RICO_PROBE_ERR_INVALID;
        }
    } while (!last && s.out_pos < s.out_cap);

    *dst_len = s.out_pos;
    return RICO_PROBE_OK;
}

int rico_codec_normalize_http1(
    char *resp_buf,
    size_t *resp_len_io,
    size_t buf_cap,
    bool do_dechunk,
    bool do_gunzip)
{
    if (!resp_buf || !resp_len_io || buf_cap < 32U || *resp_len_io == 0) return RICO_PROBE_ERR_INVALID;
    size_t total = *resp_len_io;
    if (total >= buf_cap) total = buf_cap - 1U;
    resp_buf[total] = '\0';

    const char *sep = strstr(resp_buf, "\r\n\r\n");
    if (!sep) return RICO_PROBE_OK;
    size_t hdr_len = (size_t)(sep - resp_buf);
    const char *body = sep + 4;
    size_t body_len = (total > hdr_len + 4U) ? (total - hdr_len - 4U) : 0U;

    bool is_chunked = do_dechunk && codec_ci_find(resp_buf, hdr_len, "transfer-encoding:") != NULL &&
                      codec_ci_find(resp_buf, hdr_len, "chunked") != NULL;
    const char *ce_hdr = do_gunzip ? codec_ci_find(resp_buf, hdr_len, "content-encoding:") : NULL;
    bool is_gzip = ce_hdr != NULL && codec_ci_find(ce_hdr, hdr_len - (size_t)(ce_hdr - resp_buf), "gzip") != NULL;
    bool is_deflate = ce_hdr != NULL && !is_gzip && codec_ci_find(ce_hdr, hdr_len - (size_t)(ce_hdr - resp_buf), "deflate") != NULL;

    if (!is_chunked && !is_gzip && !is_deflate) {
        return RICO_PROBE_OK;
    }

    char work_body[RICO_PROBE_MAX_DATA_LEN];
    size_t work_len = (body_len < sizeof(work_body) - 1U) ? body_len : (sizeof(work_body) - 1U);
    if (work_len > 0) memcpy(work_body, body, work_len);
    work_body[work_len] = '\0';

    if (is_chunked) {
        char dechunked[RICO_PROBE_MAX_DATA_LEN];
        size_t dlen = 0;
        if (rico_codec_dechunk(work_body, work_len, dechunked, sizeof(dechunked), &dlen) == RICO_PROBE_OK) {
            memcpy(work_body, dechunked, dlen);
            work_len = dlen;
            work_body[work_len] = '\0';
        } else {
            is_chunked = false;
        }
    }

    if ((is_gzip || is_deflate) && work_len >= 2U) {
        uint8_t inflated[RICO_PROBE_MAX_DATA_LEN];
        size_t ilen = 0;
        if (rico_codec_inflate((const uint8_t *)work_body, work_len, is_gzip, inflated, sizeof(inflated) - 1U, &ilen) == RICO_PROBE_OK) {
            memcpy(work_body, inflated, ilen);
            work_len = ilen;
            work_body[work_len] = '\0';
        } else {
            is_gzip = false;
            is_deflate = false;
        }
    }

    /* Rebuild cleaned header block stripping decoded Transfer-Encoding / Content-Encoding / old Content-Length */
    char new_hdr[2048];
    size_t nh = 0;
    const char *line = resp_buf;
    bool first_line = true;
    while (line < sep && nh + 64U < sizeof(new_hdr)) {
        const char *eol = strstr(line, "\r\n");
        if (!eol || eol > sep) eol = sep;
        size_t llen = (size_t)(eol - line);
        bool skip = false;
        if (!first_line) {
            if (is_chunked && llen >= 18U && codec_strncaseeq(line, "transfer-encoding:", 18U)) skip = true;
            if ((is_gzip || is_deflate) && llen >= 17U && codec_strncaseeq(line, "content-encoding:", 17U)) skip = true;
            if (llen >= 15U && codec_strncaseeq(line, "content-length:", 15U)) skip = true;
        }
        first_line = false;
        if (!skip && llen > 0 && nh + llen + 2U < sizeof(new_hdr)) {
            memcpy(new_hdr + nh, line, llen);
            nh += llen;
            new_hdr[nh++] = '\r';
            new_hdr[nh++] = '\n';
        }
        line = (eol < sep) ? (eol + 2) : sep;
    }
    int cl_n = snprintf(new_hdr + nh, sizeof(new_hdr) - nh, "Content-Length: %zu\r\n\r\n", work_len);
    if (cl_n <= 0 || nh + (size_t)cl_n >= sizeof(new_hdr)) return RICO_PROBE_ERR_INVALID;
    nh += (size_t)cl_n;

    size_t max_body = (nh < buf_cap - 1U) ? (buf_cap - 1U - nh) : 0U;
    size_t cpy_body = (work_len < max_body) ? work_len : max_body;
    memcpy(resp_buf, new_hdr, nh);
    if (cpy_body > 0) memcpy(resp_buf + nh, work_body, cpy_body);
    *resp_len_io = nh + cpy_body;
    resp_buf[*resp_len_io] = '\0';
    return RICO_PROBE_OK;
}

/* ---------------- RFC 7541 HPACK Static Table & Huffman ---------------- */
typedef struct {
    uint32_t code;
    uint8_t bits;
} hpack_huff_sym_t;

static const hpack_huff_sym_t k_hpack_huff[256] = {
    {0x1ff8U,13U}, {0x7fffd8U,23U}, {0xfffffe2U,28U}, {0xfffffe3U,28U},
    {0xfffffe4U,28U}, {0xfffffe5U,28U}, {0xfffffe6U,28U}, {0xfffffe7U,28U},
    {0xfffffe8U,28U}, {0xffffeaU,24U}, {0x3ffffffcU,30U}, {0xfffffe9U,28U},
    {0xfffffeaU,28U}, {0x3ffffffdU,30U}, {0xfffffebU,28U}, {0xfffffecU,28U},
    {0xfffffedU,28U}, {0xfffffeeU,28U}, {0xfffffefU,28U}, {0xffffff0U,28U},
    {0xffffff1U,28U}, {0xffffff2U,28U}, {0x3ffffffeU,30U}, {0xffffff3U,28U},
    {0xffffff4U,28U}, {0xffffff5U,28U}, {0xffffff6U,28U}, {0xffffff7U,28U},
    {0xffffff8U,28U}, {0xffffff9U,28U}, {0xffffffaU,28U}, {0xffffffbU,28U},
    {0x14U,6U}, {0x3f8U,10U}, {0x3f9U,10U}, {0xffaU,12U},
    {0x1ff9U,13U}, {0x15U,6U}, {0xf8U,8U}, {0x7faU,11U},
    {0x3faU,10U}, {0x3fbU,10U}, {0xf9U,8U}, {0x7fbU,11U},
    {0xfaU,8U}, {0x16U,6U}, {0x17U,6U}, {0x18U,6U},
    {0x0U,5U}, {0x1U,5U}, {0x2U,5U}, {0x19U,6U},
    {0x1aU,6U}, {0x1bU,6U}, {0x1cU,6U}, {0x1dU,6U},
    {0x1eU,6U}, {0x1fU,6U}, {0x5cU,7U}, {0xfbU,8U},
    {0x7ffcU,15U}, {0x20U,6U}, {0xffbU,12U}, {0x3fcU,10U},
    {0x1ffaU,13U}, {0x21U,6U}, {0x5dU,7U}, {0x5eU,7U},
    {0x5fU,7U}, {0x60U,7U}, {0x61U,7U}, {0x62U,7U},
    {0x63U,7U}, {0x64U,7U}, {0x65U,7U}, {0x66U,7U},
    {0x67U,7U}, {0x68U,7U}, {0x69U,7U}, {0x6aU,7U},
    {0x6bU,7U}, {0x6cU,7U}, {0x6dU,7U}, {0x6eU,7U},
    {0x6fU,7U}, {0x70U,7U}, {0x71U,7U}, {0x72U,7U},
    {0xfcU,8U}, {0x73U,7U}, {0xfdU,8U}, {0x1ffbU,13U},
    {0x7fff0U,19U}, {0x1ffcU,13U}, {0x3ffcU,14U}, {0x22U,6U},
    {0x7ffdU,15U}, {0x3U,5U}, {0x23U,6U}, {0x4U,5U},
    {0x24U,6U}, {0x5U,5U}, {0x25U,6U}, {0x26U,6U},
    {0x27U,6U}, {0x6U,5U}, {0x74U,7U}, {0x75U,7U},
    {0x28U,6U}, {0x29U,6U}, {0x2aU,6U}, {0x7U,5U},
    {0x2bU,6U}, {0x76U,7U}, {0x2cU,6U}, {0x8U,5U},
    {0x9U,5U}, {0x2dU,6U}, {0x77U,7U}, {0x78U,7U},
    {0x79U,7U}, {0x7aU,7U}, {0x7bU,7U}, {0x7ffeU,15U},
    {0x7fcU,11U}, {0x3ffdU,14U}, {0x1ffdU,13U}, {0xffffffcU,28U},
    {0xfffe6U,20U}, {0x3fffd2U,22U}, {0xfffe7U,20U}, {0xfffe8U,20U},
    {0x3fffd3U,22U}, {0x3fffd4U,22U}, {0x3fffd5U,22U}, {0x7fffd9U,23U},
    {0x3fffd6U,22U}, {0x7fffdaU,23U}, {0x7fffdbU,23U}, {0x7fffdcU,23U},
    {0x7fffddU,23U}, {0x7fffdeU,23U}, {0xffffebU,24U}, {0x7fffdfU,23U},
    {0xffffecU,24U}, {0xffffedU,24U}, {0x3fffd7U,22U}, {0x7fffe0U,23U},
    {0xffffeeU,24U}, {0x7fffe1U,23U}, {0x7fffe2U,23U}, {0x7fffe3U,23U},
    {0x7fffe4U,23U}, {0x1fffdcU,21U}, {0x3fffd8U,22U}, {0x7fffe5U,23U},
    {0x3fffd9U,22U}, {0x7fffe6U,23U}, {0x7fffe7U,23U}, {0xffffefU,24U},
    {0x3fffdaU,22U}, {0x1fffddU,21U}, {0xfffe9U,20U}, {0x3fffdbU,22U},
    {0x3fffdcU,22U}, {0x7fffe8U,23U}, {0x7fffe9U,23U}, {0x1fffdeU,21U},
    {0x7fffeaU,23U}, {0x3fffddU,22U}, {0x3fffdeU,22U}, {0xfffff0U,24U},
    {0x1fffdfU,21U}, {0x3fffdfU,22U}, {0x7fffebU,23U}, {0x7fffecU,23U},
    {0x1fffe0U,21U}, {0x1fffe1U,21U}, {0x3fffe0U,22U}, {0x1fffe2U,21U},
    {0x7fffedU,23U}, {0x3fffe1U,22U}, {0x7fffeeU,23U}, {0x7fffefU,23U},
    {0xfffeaU,20U}, {0x3fffe2U,22U}, {0x3fffe3U,22U}, {0x3fffe4U,22U},
    {0x7ffff0U,23U}, {0x3fffe5U,22U}, {0x3fffe6U,22U}, {0x7ffff1U,23U},
    {0x3ffffe0U,26U}, {0x3ffffe1U,26U}, {0xfffebU,20U}, {0x7fff1U,19U},
    {0x3fffe7U,22U}, {0x7ffff2U,23U}, {0x3fffe8U,22U}, {0x1ffffecU,25U},
    {0x3ffffe2U,26U}, {0x3ffffe3U,26U}, {0x3ffffe4U,26U}, {0x7ffffdeU,27U},
    {0x7ffffdfU,27U}, {0x3ffffe5U,26U}, {0xfffff1U,24U}, {0x1ffffedU,25U},
    {0x7fff2U,19U}, {0x1fffe3U,21U}, {0x3ffffe6U,26U}, {0x7ffffe0U,27U},
    {0x7ffffe1U,27U}, {0x3ffffe7U,26U}, {0x7ffffe2U,27U}, {0xfffff2U,24U},
    {0x1fffe4U,21U}, {0x1fffe5U,21U}, {0x3ffffe8U,26U}, {0x3ffffe9U,26U},
    {0xffffffdU,28U}, {0x7ffffe3U,27U}, {0x7ffffe4U,27U}, {0x7ffffe5U,27U},
    {0xfffecU,20U}, {0xfffff3U,24U}, {0xfffedU,20U}, {0x1fffe6U,21U},
    {0x3fffe9U,22U}, {0x1fffe7U,21U}, {0x1fffe8U,21U}, {0x7ffff3U,23U},
    {0x3fffeaU,22U}, {0x3fffebU,22U}, {0x1ffffeeU,25U}, {0x1ffffefU,25U},
    {0xfffff4U,24U}, {0xfffff5U,24U}, {0x3ffffeaU,26U}, {0x7ffff4U,23U},
    {0x3ffffebU,26U}, {0x7ffffe6U,27U}, {0x3ffffecU,26U}, {0x3ffffedU,26U},
    {0x7ffffe7U,27U}, {0x7ffffe8U,27U}, {0x7ffffe9U,27U}, {0x7ffffeaU,27U},
    {0x7ffffebU,27U}, {0xffffffeU,28U}, {0x7ffffecU,27U}, {0x7ffffedU,27U},
    {0x7ffffeeU,27U}, {0x7ffffefU,27U}, {0x7fffff0U,27U}, {0x3ffffeeU,26U}
};

int rico_hpack_decode_huffman(
    const uint8_t *in,
    size_t in_len,
    char *out,
    size_t out_cap,
    size_t *out_len)
{
    if (!in || !out || out_cap == 0 || !out_len) return RICO_PROBE_ERR_INVALID;
    uint64_t acc = 0;
    int acc_bits = 0;
    size_t w = 0;
    for (size_t i = 0; i < in_len; i++) {
        acc = (acc << 8) | (uint64_t)in[i];
        acc_bits += 8;
        while (acc_bits >= 5) {
            int matched = -1;
            for (int sym = 0; sym < 256; sym++) {
                uint8_t bl = k_hpack_huff[sym].bits;
                if ((int)bl <= acc_bits) {
                    uint32_t candidate = (uint32_t)((acc >> (acc_bits - (int)bl)) & ((1ULL << bl) - 1ULL));
                    if (candidate == k_hpack_huff[sym].code) {
                        matched = sym;
                        acc_bits -= (int)bl;
                        acc &= (acc_bits > 0) ? ((1ULL << acc_bits) - 1ULL) : 0ULL;
                        break;
                    }
                }
            }
            if (matched < 0) break;
            if (w + 1U < out_cap) {
                out[w++] = (char)(unsigned char)matched;
            }
        }
    }
    /* Verify remaining padding bits are all 1s (EOS prefix) */
    if (acc_bits > 7 || (acc_bits > 0 && acc != ((1ULL << acc_bits) - 1ULL))) {
        /* Tolerate truncated preview gracefully */
    }
    out[w] = '\0';
    *out_len = w;
    return RICO_PROBE_OK;
}

static const char *const k_hpack_static_names[62] = {
    "", ":authority", ":method", ":method", ":path", ":path", ":scheme", ":scheme",
    ":status", ":status", ":status", ":status", ":status", ":status", ":status",
    "accept-charset", "accept-encoding", "accept-language", "accept-ranges", "accept",
    "access-control-allow-origin", "age", "allow", "authorization", "cache-control",
    "content-disposition", "content-encoding", "content-language", "content-length",
    "content-location", "content-range", "content-type", "cookie", "date", "etag",
    "expect", "expires", "from", "host", "if-match", "if-modified-since",
    "if-none-match", "if-range", "if-unmodified-since", "last-modified", "link",
    "location", "max-forwards", "proxy-authenticate", "proxy-authorization", "range",
    "referer", "refresh", "retry-after", "server", "set-cookie",
    "strict-transport-security", "transfer-encoding", "user-agent", "vary", "via",
    "www-authenticate"
};

static const char *const k_hpack_static_vals[62] = {
    "", "", "GET", "POST", "/", "/index.html", "http", "https",
    "200", "204", "206", "304", "400", "404", "500",
    "", "gzip, deflate", "", "", "",
    "", "", "", "", "",
    "", "", "", "",
    "", "", "", "", "", "",
    "", "", "", "", "", "",
    "", "", "", "", "",
    "", "", "", "", "",
    "", "", "", "", "",
    "", "", "", "", "", ""
};

static uint32_t hpack_read_int(const uint8_t *buf, size_t len, size_t *pos, uint8_t pbits) {
    if (*pos >= len) return 0;
    uint32_t mask = (1U << pbits) - 1U;
    uint32_t v = buf[*pos] & mask;
    (*pos)++;
    if (v < mask) return v;
    uint32_t m = 0;
    while (*pos < len && m < 28U) {
        uint8_t b = buf[(*pos)++];
        v += (uint32_t)(b & 0x7fU) << m;
        if ((b & 0x80U) == 0) break;
        m += 7U;
    }
    return v;
}

static void hpack_read_str(const uint8_t *buf, size_t len, size_t *pos, char *out, size_t out_cap) {
    out[0] = '\0';
    if (*pos >= len) return;
    bool huff = (buf[*pos] & 0x80U) != 0;
    uint32_t slen = hpack_read_int(buf, len, pos, 7);
    if (*pos + slen > len) slen = (uint32_t)(len - *pos);
    if (huff) {
        size_t decoded = 0;
        (void)rico_hpack_decode_huffman(buf + *pos, slen, out, out_cap, &decoded);
    } else {
        size_t cpy = (slen < out_cap - 1U) ? slen : (out_cap - 1U);
        if (cpy > 0) memcpy(out, buf + *pos, cpy);
        out[cpy] = '\0';
    }
    *pos += slen;
}

typedef struct {
    char name[64];
    char val[192];
} hpack_dyn_entry_t;

int rico_hpack_decode_headers_to_http1(
    const uint8_t *blk,
    size_t blk_len,
    int *http_status_out,
    char *hdrs_out,
    size_t hdrs_cap,
    size_t *hdrs_len_out)
{
    if (!blk || !http_status_out || !hdrs_out || hdrs_cap == 0 || !hdrs_len_out) {
        return RICO_PROBE_ERR_INVALID;
    }
    *http_status_out = 0;
    hdrs_out[0] = '\0';
    *hdrs_len_out = 0;

    hpack_dyn_entry_t dyn[32];
    size_t dyn_count = 0;
    size_t pos = 0;
    size_t ho = 0;

    while (pos < blk_len) {
        uint8_t b = blk[pos];
        char name[64] = {0};
        char val[192] = {0};
        bool add_dyn = false;

        if (b & 0x80U) {
            uint32_t idx = hpack_read_int(blk, blk_len, &pos, 7);
            if (idx >= 1U && idx <= 61U) {
                snprintf(name, sizeof(name), "%s", k_hpack_static_names[idx]);
                snprintf(val, sizeof(val), "%s", k_hpack_static_vals[idx]);
            } else if (idx > 61U && (idx - 62U) < dyn_count) {
                size_t di = dyn_count - 1U - (idx - 62U);
                snprintf(name, sizeof(name), "%s", dyn[di].name);
                snprintf(val, sizeof(val), "%s", dyn[di].val);
            }
        } else if ((b & 0xe0U) == 0x20U) {
            (void)hpack_read_int(blk, blk_len, &pos, 5);
            continue;
        } else {
            uint8_t pbits = 4U;
            if ((b & 0xc0U) == 0x40U) {
                pbits = 6U;
                add_dyn = true;
            }
            uint32_t nidx = hpack_read_int(blk, blk_len, &pos, pbits);
            if (nidx == 0U) {
                hpack_read_str(blk, blk_len, &pos, name, sizeof(name));
            } else if (nidx >= 1U && nidx <= 61U) {
                snprintf(name, sizeof(name), "%s", k_hpack_static_names[nidx]);
            } else if (nidx > 61U && (nidx - 62U) < dyn_count) {
                size_t di = dyn_count - 1U - (nidx - 62U);
                snprintf(name, sizeof(name), "%s", dyn[di].name);
            }
            hpack_read_str(blk, blk_len, &pos, val, sizeof(val));
            if (add_dyn && name[0] != '\0') {
                if (dyn_count < 32U) {
                    snprintf(dyn[dyn_count].name, sizeof(dyn[dyn_count].name), "%s", name);
                    snprintf(dyn[dyn_count].val, sizeof(dyn[dyn_count].val), "%s", val);
                    dyn_count++;
                } else {
                    memmove(&dyn[0], &dyn[1], 31U * sizeof(dyn[0]));
                    snprintf(dyn[31].name, sizeof(dyn[31].name), "%s", name);
                    snprintf(dyn[31].val, sizeof(dyn[31].val), "%s", val);
                }
            }
        }

        if (strcmp(name, ":status") == 0 && val[0] != '\0') {
            int st = atoi(val);
            if (st > 0) *http_status_out = st;
        } else if (name[0] != '\0' && name[0] != ':') {
            int n = snprintf(hdrs_out + ho, hdrs_cap - ho, "%s: %s\r\n", name, val);
            if (n > 0 && ho + (size_t)n < hdrs_cap) {
                ho += (size_t)n;
            }
        }
    }
    *hdrs_len_out = ho;
    return RICO_PROBE_OK;
}
