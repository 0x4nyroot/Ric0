#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "rico_probe_v4.h"
#include "monocypher.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <winsock2.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

/* Pure-C11 RFC 8446 TLS 1.3 Client (TLS_CHACHA20_POLY1305_SHA256 + X25519)
 * Built cleanly on Monocypher (X25519 + RFC 8439 ChaCha20-Poly1305) + SDK SHA-256.
 * Zero OpenSSL / glibc external dependency for static musl-libc runners. */

#define T13_MAX_PT_CHUNK   16384U
#define T13_MAX_REC_BODY   16640U

static void t13_set_err(char *err_out, size_t err_cap, const char *msg) {
    if (err_out && err_cap > 0 && msg) {
        snprintf(err_out, err_cap, "%s", msg);
    }
}

static bool t13_random_bytes(uint8_t *out, size_t len) {
    if (!out || len == 0) return true;
#if !defined(_WIN32)
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t got = 0;
        while (got < len) {
            ssize_t n = read(fd, out + got, len - got);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            got += (size_t)n;
        }
        close(fd);
        if (got == len) return true;
    }
#endif
    return false;
}

static bool t13_is_ip_literal(const char *host) {
    if (!host || host[0] == '\0') return true;
    if (strchr(host, ':') != NULL) return true; /* IPv6 */
    bool all_ip4 = true;
    for (size_t i = 0; host[i] != '\0'; i++) {
        char c = host[i];
        if ((c < '0' || c > '9') && c != '.') {
            all_ip4 = false;
            break;
        }
    }
    return all_ip4;
}

static int t13_send_all(int sock, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(sock, (const char *)(buf + sent), (int)(len - sent), 0);
        if (n < 0) {
#if !defined(_WIN32)
            if (errno == EINTR) continue;
#endif
            return RICO_PROBE_ERR_FAILED;
        }
        if (n == 0) return RICO_PROBE_ERR_FAILED;
        sent += (size_t)n;
    }
    return RICO_PROBE_OK;
}

static int t13_recv_exact(int sock, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(sock, (char *)(buf + got), (int)(len - got), 0);
        if (n < 0) {
#if !defined(_WIN32)
            if (errno == EINTR) continue;
#endif
            return RICO_PROBE_ERR_FAILED;
        }
        if (n == 0) return RICO_PROBE_ERR_FAILED;
        got += (size_t)n;
    }
    return RICO_PROBE_OK;
}

static void t13_hkdf_extract(
    const uint8_t salt[32],
    const uint8_t *ikm,
    size_t ikm_len,
    uint8_t prk_out[32])
{
    static const uint8_t k_zero32[32] = {0};
    const uint8_t *s = salt ? salt : k_zero32;
    rico_v4_hmac_sha256(s, 32U, ikm ? ikm : k_zero32, ikm_len, prk_out);
}

static void t13_hkdf_expand_label(
    const uint8_t secret[32],
    const char *label,
    const uint8_t *context,
    size_t ctx_len,
    uint8_t *out,
    size_t out_len)
{
    /* RFC 8446 Sec 7.1: HkdfLabel + 0x01 counter byte (out_len <= 32) */
    uint8_t info[320];
    size_t lbl_len = strlen(label);
    size_t full_lbl_len = 6U + lbl_len; /* "tls13 " + label */
    if (full_lbl_len > 255U || ctx_len > 255U || out_len > 32U) {
        memset(out, 0, out_len);
        return;
    }

    size_t pos = 0;
    info[pos++] = (uint8_t)((out_len >> 8) & 0xFFU);
    info[pos++] = (uint8_t)(out_len & 0xFFU);
    info[pos++] = (uint8_t)full_lbl_len;
    memcpy(info + pos, "tls13 ", 6U);
    pos += 6U;
    memcpy(info + pos, label, lbl_len);
    pos += lbl_len;
    info[pos++] = (uint8_t)ctx_len;
    if (ctx_len > 0 && context) {
        memcpy(info + pos, context, ctx_len);
        pos += ctx_len;
    }
    info[pos++] = 0x01U; /* T(1) counter */

    uint8_t digest[32];
    rico_v4_hmac_sha256(secret, 32U, info, pos, digest);
    memcpy(out, digest, out_len);
    rico_probe_secure_zero(digest, sizeof(digest));
    rico_probe_secure_zero(info, sizeof(info));
}

static void t13_derive_key_iv(
    const uint8_t traffic_secret[32],
    uint8_t key_out[32],
    uint8_t iv_out[12])
{
    t13_hkdf_expand_label(traffic_secret, "key", NULL, 0U, key_out, 32U);
    t13_hkdf_expand_label(traffic_secret, "iv", NULL, 0U, iv_out, 12U);
}

static void t13_build_nonce(const uint8_t iv[12], uint64_t seq, uint8_t nonce_out[12]) {
    memcpy(nonce_out, iv, 12U);
    for (int i = 0; i < 8; i++) {
        nonce_out[11 - i] ^= (uint8_t)((seq >> (i * 8)) & 0xFFU);
    }
}

static int t13_send_encrypted_record(
    int sock,
    const uint8_t key[32],
    const uint8_t iv[12],
    uint64_t *seq_io,
    uint8_t inner_type,
    const uint8_t *pt,
    size_t pt_len)
{
    if (pt_len > T13_MAX_PT_CHUNK || (!pt && pt_len > 0)) return RICO_PROBE_ERR_INVALID;
    uint8_t *inner = (uint8_t *)malloc(pt_len + 1U);
    uint8_t *rec = (uint8_t *)malloc(5U + pt_len + 1U + 16U);
    if (!inner || !rec) {
        free(inner);
        free(rec);
        return RICO_PROBE_ERR_INTERNAL;
    }
    if (pt_len > 0) memcpy(inner, pt, pt_len);
    inner[pt_len] = inner_type;

    size_t ct_len = pt_len + 1U;
    size_t rec_payload_len = ct_len + 16U;
    rec[0] = 0x17U;
    rec[1] = 0x03U;
    rec[2] = 0x03U;
    rec[3] = (uint8_t)((rec_payload_len >> 8) & 0xFFU);
    rec[4] = (uint8_t)(rec_payload_len & 0xFFU);

    uint8_t nonce[12];
    t13_build_nonce(iv, *seq_io, nonce);
    crypto_aead_ctx aead;
    crypto_aead_init_ietf(&aead, key, nonce);
    crypto_aead_write(&aead, rec + 5U, rec + 5U + ct_len, rec, 5U, inner, ct_len);
    crypto_wipe(&aead, sizeof(aead));
    rico_probe_secure_zero(nonce, sizeof(nonce));
    rico_probe_secure_zero(inner, pt_len + 1U);
    free(inner);

    int rc = t13_send_all(sock, rec, 5U + rec_payload_len);
    free(rec);
    if (rc == RICO_PROBE_OK) {
        (*seq_io)++;
    }
    return rc;
}

static int t13_recv_record(
    int sock,
    uint8_t *rec_type_out,
    uint8_t *body_out,
    size_t body_cap,
    size_t *body_len_out,
    uint8_t aad_out[5])
{
    uint8_t hdr[5];
    if (t13_recv_exact(sock, hdr, 5U) != RICO_PROBE_OK) return RICO_PROBE_ERR_FAILED;
    size_t rlen = ((size_t)hdr[3] << 8) | (size_t)hdr[4];
    if (rlen > body_cap) return RICO_PROBE_ERR_FAILED;
    if (rlen > 0 && t13_recv_exact(sock, body_out, rlen) != RICO_PROBE_OK) {
        return RICO_PROBE_ERR_FAILED;
    }
    if (rec_type_out) *rec_type_out = hdr[0];
    if (body_len_out) *body_len_out = rlen;
    if (aad_out) memcpy(aad_out, hdr, 5U);
    return RICO_PROBE_OK;
}

static int t13_decrypt_record(
    int sock,
    const uint8_t key[32],
    const uint8_t iv[12],
    uint64_t *seq_io,
    uint8_t *inner_type_out,
    uint8_t *pt_out,
    size_t pt_cap,
    size_t *pt_len_out)
{
    uint8_t raw[T13_MAX_REC_BODY + 512U];
    for (;;) {
        uint8_t rtype = 0;
        size_t rlen = 0;
        uint8_t aad[5];
        if (t13_recv_record(sock, &rtype, raw, sizeof(raw), &rlen, aad) != RICO_PROBE_OK) {
            rico_probe_secure_zero(raw, sizeof(raw));
            return RICO_PROBE_ERR_FAILED;
        }
        if (rtype == 0x14U) {
            /* Ignore RFC 8446 middlebox ChangeCipherSpec records */
            continue;
        }
        if (rtype == 0x15U) {
            rico_probe_secure_zero(raw, sizeof(raw));
            return RICO_PROBE_ERR_FAILED;
        }
        if (rtype != 0x17U || rlen < 17U) {
            rico_probe_secure_zero(raw, sizeof(raw));
            return RICO_PROBE_ERR_FAILED;
        }

        size_t ct_len = rlen - 16U;
        if (ct_len > pt_cap) {
            rico_probe_secure_zero(raw, sizeof(raw));
            return RICO_PROBE_ERR_FAILED;
        }

        uint8_t nonce[12];
        t13_build_nonce(iv, *seq_io, nonce);
        crypto_aead_ctx aead;
        crypto_aead_init_ietf(&aead, key, nonce);
        int mismatch = crypto_aead_read(&aead, pt_out, raw + ct_len, aad, 5U, raw, ct_len);
        crypto_wipe(&aead, sizeof(aead));
        rico_probe_secure_zero(nonce, sizeof(nonce));
        rico_probe_secure_zero(raw, sizeof(raw));

        if (mismatch != 0) {
            return RICO_PROBE_ERR_FAILED;
        }
        (*seq_io)++;

        /* Scan backwards past trailing zero padding to recover inner ContentType */
        size_t pos = ct_len;
        while (pos > 0 && pt_out[pos - 1U] == 0U) {
            pos--;
        }
        if (pos == 0) return RICO_PROBE_ERR_FAILED;
        *inner_type_out = pt_out[pos - 1U];
        *pt_len_out = pos - 1U;
        return RICO_PROBE_OK;
    }
}

static bool t13_parse_server_hello(
    const uint8_t *hs_msg,
    size_t hs_len,
    uint8_t server_pub_out[32],
    char *err_out,
    size_t err_cap)
{
    static const uint8_t k_hrr_magic[32] = {
        0xCF,0x21,0xAD,0x74,0xE5,0x9A,0x61,0x11,0xBE,0x1D,0x8C,0x02,0x1E,0x65,0xB8,0x91,
        0xC2,0xA2,0x11,0x16,0x7A,0xBB,0x8C,0x5E,0x07,0x9E,0x09,0xE2,0xC8,0xA8,0x33,0x9C
    };
    if (!hs_msg || hs_len < 42U || hs_msg[0] != 0x02U) {
        t13_set_err(err_out, err_cap, "Expected TLS 1.3 ServerHello");
        return false;
    }
    const uint8_t *p = hs_msg + 4U;
    size_t rem = hs_len - 4U;
    if (rem < 34U) return false;
    if (memcmp(p + 2U, k_hrr_magic, 32U) == 0) {
        t13_set_err(err_out, err_cap, "Server requested HelloRetryRequest (unsupported in static TLS 1.3)");
        return false;
    }
    p += 34U;
    rem -= 34U;
    if (rem < 1U) return false;
    uint8_t sid_len = p[0];
    p += 1U;
    rem -= 1U;
    if (rem < (size_t)sid_len + 5U) return false;
    p += sid_len;
    rem -= sid_len;

    uint16_t suite = ((uint16_t)p[0] << 8) | (uint16_t)p[1];
    if (suite != 0x1303U) {
        t13_set_err(err_out, err_cap, "Server did not negotiate TLS_CHACHA20_POLY1305_SHA256 (0x1303)");
        return false;
    }
    p += 3U; /* cipher_suite(2) + compression(1) */
    rem -= 3U;

    uint16_t exts_len = ((uint16_t)p[0] << 8) | (uint16_t)p[1];
    p += 2U;
    rem -= 2U;
    if (rem < exts_len) return false;

    bool got_ver13 = false;
    bool got_x25519 = false;
    size_t off = 0;
    while (off + 4U <= exts_len) {
        uint16_t etype = ((uint16_t)p[off] << 8) | (uint16_t)p[off + 1U];
        uint16_t elen  = ((uint16_t)p[off + 2U] << 8) | (uint16_t)p[off + 3U];
        off += 4U;
        if (off + elen > exts_len) return false;
        if (etype == 0x002bU && elen == 2U) {
            uint16_t sv = ((uint16_t)p[off] << 8) | (uint16_t)p[off + 1U];
            if (sv == 0x0304U) got_ver13 = true;
        } else if (etype == 0x0033U && elen == 36U) {
            uint16_t grp = ((uint16_t)p[off] << 8) | (uint16_t)p[off + 1U];
            uint16_t klen = ((uint16_t)p[off + 2U] << 8) | (uint16_t)p[off + 3U];
            if (grp == 0x001dU && klen == 32U) {
                memcpy(server_pub_out, p + off + 4U, 32U);
                got_x25519 = true;
            }
        }
        off += elen;
    }
    if (!got_ver13 || !got_x25519) {
        t13_set_err(err_out, err_cap, "ServerHello missing TLS 1.3 version or X25519 key_share");
        return false;
    }
    return true;
}

static void t13_parse_enc_extensions(const uint8_t *hs_msg, size_t hs_len, char *alpn_out, size_t alpn_cap) {
    if (!hs_msg || hs_len < 6U || !alpn_out || alpn_cap == 0) return;
    alpn_out[0] = '\0';
    size_t body_len = hs_len - 4U;
    const uint8_t *b = hs_msg + 4U;
    if (body_len < 2U) return;
    uint16_t exts_len = ((uint16_t)b[0] << 8) | (uint16_t)b[1];
    if (2U + exts_len > body_len) return;
    size_t off = 2U;
    while (off + 4U <= 2U + exts_len) {
        uint16_t etype = ((uint16_t)b[off] << 8) | (uint16_t)b[off + 1U];
        uint16_t elen = ((uint16_t)b[off + 2U] << 8) | (uint16_t)b[off + 3U];
        off += 4U;
        if (off + elen > 2U + exts_len) break;
        if (etype == 0x0010U && elen >= 4U) {
            uint8_t plen = b[off + 2U];
            if ((size_t)plen + 3U <= elen && plen > 0) {
                size_t cpy = (plen < alpn_cap - 1U) ? plen : (alpn_cap - 1U);
                memcpy(alpn_out, b + off + 3U, cpy);
                alpn_out[cpy] = '\0';
            }
        }
        off += elen;
    }
}

int rico_v4_tls13_connect(
    int sock,
    const char *server_name,
    const uint8_t *alpn_wire,
    size_t alpn_len,
    rico_v4_tls13_conn_t *conn,
    char *err_out,
    size_t err_cap)
{
    if (sock < 0 || !conn) return RICO_PROBE_ERR_INVALID;
    memset(conn, 0, sizeof(*conn));
    conn->sock = sock;

    uint8_t c_priv[32], c_pub[32], c_rand[32], c_sid[32];
    if (!t13_random_bytes(c_priv, 32U) || !t13_random_bytes(c_rand, 32U) || !t13_random_bytes(c_sid, 32U)) {
        t13_set_err(err_out, err_cap, "CSPRNG /dev/urandom read failed");
        return RICO_PROBE_ERR_FAILED;
    }
    crypto_x25519_public_key(c_pub, c_priv);

    /* Build RFC 8446 ClientHello advertising TLS 1.3 + X25519 + TLS_CHACHA20_POLY1305_SHA256 */
    uint8_t ch[768];
    size_t p = 0;
    ch[p++] = 0x16U; ch[p++] = 0x03U; ch[p++] = 0x01U; /* record header */
    size_t rec_len_pos = p; p += 2U;

    size_t hs_start = p;
    ch[p++] = 0x01U; /* ClientHello */
    size_t hs_len_pos = p; p += 3U;

    ch[p++] = 0x03U; ch[p++] = 0x03U; /* legacy_version TLS 1.2 */
    memcpy(ch + p, c_rand, 32U); p += 32U;
    ch[p++] = 32U;
    memcpy(ch + p, c_sid, 32U); p += 32U;

    /* cipher_suites: TLS_CHACHA20_POLY1305_SHA256 (0x1303) */
    ch[p++] = 0x00U; ch[p++] = 0x02U;
    ch[p++] = 0x13U; ch[p++] = 0x03U;

    ch[p++] = 0x01U; ch[p++] = 0x00U; /* legacy_compression_methods */

    size_t ext_len_pos = p; p += 2U;
    size_t ext_start = p;

    /* SNI (only for non-IP hostnames) */
    if (server_name && server_name[0] != '\0' && !t13_is_ip_literal(server_name)) {
        size_t hlen = strlen(server_name);
        if (hlen > 200U) hlen = 200U;
        uint16_t sni_len = (uint16_t)(hlen + 5U);
        uint16_t list_len = (uint16_t)(hlen + 3U);
        ch[p++] = 0x00U; ch[p++] = 0x00U;
        ch[p++] = (uint8_t)(sni_len >> 8); ch[p++] = (uint8_t)(sni_len & 0xFFU);
        ch[p++] = (uint8_t)(list_len >> 8); ch[p++] = (uint8_t)(list_len & 0xFFU);
        ch[p++] = 0x00U;
        ch[p++] = (uint8_t)(hlen >> 8); ch[p++] = (uint8_t)(hlen & 0xFFU);
        memcpy(ch + p, server_name, hlen);
        p += hlen;
    }

    /* supported_versions (0x002b): TLS 1.3 (0x0304) */
    ch[p++] = 0x00U; ch[p++] = 0x2bU;
    ch[p++] = 0x00U; ch[p++] = 0x03U;
    ch[p++] = 0x02U;
    ch[p++] = 0x03U; ch[p++] = 0x04U;

    /* supported_groups (0x000a): x25519 (0x001d) */
    ch[p++] = 0x00U; ch[p++] = 0x0aU;
    ch[p++] = 0x00U; ch[p++] = 0x04U;
    ch[p++] = 0x00U; ch[p++] = 0x02U;
    ch[p++] = 0x00U; ch[p++] = 0x1dU;

    /* signature_algorithms (0x000d) */
    static const uint8_t k_sigs[] = {
        0x00,0x0d, 0x00,0x0e, 0x00,0x0c,
        0x04,0x03, 0x05,0x03, 0x08,0x04, 0x08,0x05, 0x08,0x06, 0x04,0x01
    };
    memcpy(ch + p, k_sigs, sizeof(k_sigs));
    p += sizeof(k_sigs);

    /* Optional ALPN (0x0010) */
    if (alpn_wire && alpn_len > 0 && alpn_len <= 128U) {
        uint16_t elen = (uint16_t)(alpn_len + 2U);
        ch[p++] = 0x00U; ch[p++] = 0x10U;
        ch[p++] = (uint8_t)(elen >> 8); ch[p++] = (uint8_t)(elen & 0xFFU);
        ch[p++] = (uint8_t)(alpn_len >> 8); ch[p++] = (uint8_t)(alpn_len & 0xFFU);
        memcpy(ch + p, alpn_wire, alpn_len);
        p += alpn_len;
    }

    /* key_share (0x0033): X25519 public key */
    ch[p++] = 0x00U; ch[p++] = 0x33U;
    ch[p++] = 0x00U; ch[p++] = 0x26U;
    ch[p++] = 0x00U; ch[p++] = 0x24U;
    ch[p++] = 0x00U; ch[p++] = 0x1dU;
    ch[p++] = 0x00U; ch[p++] = 0x20U;
    memcpy(ch + p, c_pub, 32U);
    p += 32U;

    uint16_t ext_len = (uint16_t)(p - ext_start);
    ch[ext_len_pos] = (uint8_t)(ext_len >> 8);
    ch[ext_len_pos + 1U] = (uint8_t)(ext_len & 0xFFU);

    uint32_t hs_len = (uint32_t)(p - (hs_len_pos + 3U));
    ch[hs_len_pos] = (uint8_t)((hs_len >> 16) & 0xFFU);
    ch[hs_len_pos + 1U] = (uint8_t)((hs_len >> 8) & 0xFFU);
    ch[hs_len_pos + 2U] = (uint8_t)(hs_len & 0xFFU);

    uint16_t rec_len = (uint16_t)(p - 5U);
    ch[rec_len_pos] = (uint8_t)(rec_len >> 8);
    ch[rec_len_pos + 1U] = (uint8_t)(rec_len & 0xFFU);

    rico_v4_sha256_ctx_t t_ctx;
    rico_v4_sha256_init(&t_ctx);
    rico_v4_sha256_update(&t_ctx, ch + hs_start, p - hs_start);

    if (t13_send_all(sock, ch, p) != RICO_PROBE_OK) {
        rico_probe_secure_zero(c_priv, sizeof(c_priv));
        t13_set_err(err_out, err_cap, "Failed sending TLS 1.3 ClientHello");
        return RICO_PROBE_ERR_FAILED;
    }

    /* Receive ServerHello (plaintext record 0x16) */
    uint8_t sh_buf[2048];
    uint8_t rtype = 0;
    size_t sh_len = 0;
    for (;;) {
        if (t13_recv_record(sock, &rtype, sh_buf, sizeof(sh_buf), &sh_len, NULL) != RICO_PROBE_OK) {
            rico_probe_secure_zero(c_priv, sizeof(c_priv));
            t13_set_err(err_out, err_cap, "Server closed connection during TLS 1.3 ServerHello");
            return RICO_PROBE_ERR_FAILED;
        }
        if (rtype == 0x14U) continue;
        break;
    }
    if (rtype != 0x16U) {
        rico_probe_secure_zero(c_priv, sizeof(c_priv));
        t13_set_err(err_out, err_cap, "Server rejected TLS 1.3 ClientHello (alert/non-handshake)");
        return RICO_PROBE_ERR_FAILED;
    }

    uint8_t s_pub[32];
    if (!t13_parse_server_hello(sh_buf, sh_len, s_pub, err_out, err_cap)) {
        rico_probe_secure_zero(c_priv, sizeof(c_priv));
        return RICO_PROBE_ERR_FAILED;
    }
    rico_v4_sha256_update(&t_ctx, sh_buf, sh_len);

    uint8_t transcript_sh[32];
    {
        rico_v4_sha256_ctx_t snap = t_ctx;
        rico_v4_sha256_final(&snap, transcript_sh);
    }

    /* ECDHE shared secret */
    uint8_t shared[32];
    crypto_x25519(shared, c_priv, s_pub);
    rico_probe_secure_zero(c_priv, sizeof(c_priv));
    uint8_t zero_chk = 0;
    for (int i = 0; i < 32; i++) zero_chk |= shared[i];
    if (zero_chk == 0) {
        t13_set_err(err_out, err_cap, "X25519 all-zero shared secret rejected");
        return RICO_PROBE_ERR_FAILED;
    }

    uint8_t empty_hash[32];
    rico_v4_sha256(NULL, 0U, empty_hash);

    static const uint8_t k_z32[32] = {0};
    uint8_t early_sec[32], derived1[32], hs_sec[32];
    uint8_t c_hs_tr[32], s_hs_tr[32];
    uint8_t c_hs_key[32], c_hs_iv[12], s_hs_key[32], s_hs_iv[12];
    t13_hkdf_extract(k_z32, k_z32, 32U, early_sec);
    t13_hkdf_expand_label(early_sec, "derived", empty_hash, 32U, derived1, 32U);
    t13_hkdf_extract(derived1, shared, 32U, hs_sec);
    rico_probe_secure_zero(shared, sizeof(shared));
    rico_probe_secure_zero(early_sec, sizeof(early_sec));
    rico_probe_secure_zero(derived1, sizeof(derived1));

    t13_hkdf_expand_label(hs_sec, "c hs traffic", transcript_sh, 32U, c_hs_tr, 32U);
    t13_hkdf_expand_label(hs_sec, "s hs traffic", transcript_sh, 32U, s_hs_tr, 32U);
    t13_derive_key_iv(c_hs_tr, c_hs_key, c_hs_iv);
    t13_derive_key_iv(s_hs_tr, s_hs_key, s_hs_iv);

    /* Read encrypted server handshake messages up to Server Finished (0x14) */
    uint8_t *hs_acc = (uint8_t *)malloc(65536U);
    if (!hs_acc) {
        rico_probe_secure_zero(hs_sec, sizeof(hs_sec));
        return RICO_PROBE_ERR_INTERNAL;
    }
    size_t hs_acc_len = 0;
    uint64_t s_hs_seq = 0;
    bool got_s_finished = false;
    uint8_t transcript_sf[32];
    memset(transcript_sf, 0, sizeof(transcript_sf));

    while (!got_s_finished) {
        uint8_t pt[T13_MAX_REC_BODY + 256U];
        uint8_t inner_type = 0;
        size_t pt_len = 0;
        if (t13_decrypt_record(sock, s_hs_key, s_hs_iv, &s_hs_seq, &inner_type,
                               pt, sizeof(pt), &pt_len) != RICO_PROBE_OK) {
            t13_set_err(err_out, err_cap, "Failed decrypting server handshake flight");
            break;
        }
        if (inner_type != 0x16U || hs_acc_len + pt_len > 65536U) {
            t13_set_err(err_out, err_cap, "Unexpected record inside encrypted TLS 1.3 handshake");
            rico_probe_secure_zero(pt, sizeof(pt));
            break;
        }
        memcpy(hs_acc + hs_acc_len, pt, pt_len);
        hs_acc_len += pt_len;
        rico_probe_secure_zero(pt, sizeof(pt));

        size_t off = 0;
        while (off + 4U <= hs_acc_len) {
            uint8_t mtype = hs_acc[off];
            size_t mlen = ((size_t)hs_acc[off + 1U] << 16) |
                          ((size_t)hs_acc[off + 2U] << 8) |
                          (size_t)hs_acc[off + 3U];
            if (off + 4U + mlen > hs_acc_len) break;

            if (mtype == 0x08U) {
                t13_parse_enc_extensions(hs_acc + off, 4U + mlen, conn->selected_alpn, sizeof(conn->selected_alpn));
            }
            if (mtype == 0x14U) {
                if (mlen != 32U) {
                    t13_set_err(err_out, err_cap, "Invalid server Finished verify_data length");
                    off = hs_acc_len;
                    hs_acc_len = 0;
                    break;
                }
                uint8_t pre_fin_tr[32], s_fin_key[32], exp_fin[32];
                rico_v4_sha256_ctx_t snap = t_ctx;
                rico_v4_sha256_final(&snap, pre_fin_tr);
                t13_hkdf_expand_label(s_hs_tr, "finished", NULL, 0U, s_fin_key, 32U);
                rico_v4_hmac_sha256(s_fin_key, 32U, pre_fin_tr, 32U, exp_fin);
                int eq = crypto_verify32(hs_acc + off + 4U, exp_fin);
                rico_probe_secure_zero(s_fin_key, sizeof(s_fin_key));
                rico_probe_secure_zero(exp_fin, sizeof(exp_fin));
                if (eq != 0) {
                    t13_set_err(err_out, err_cap, "TLS 1.3 Server Finished MAC verification failed (fail-closed)");
                    off = hs_acc_len;
                    hs_acc_len = 0;
                    break;
                }
                rico_v4_sha256_update(&t_ctx, hs_acc + off, 4U + mlen);
                rico_v4_sha256_final(&t_ctx, transcript_sf);
                got_s_finished = true;
                off += 4U + mlen;
                break;
            } else {
                rico_v4_sha256_update(&t_ctx, hs_acc + off, 4U + mlen);
                off += 4U + mlen;
            }
        }
        if (off > 0 && off <= hs_acc_len) {
            memmove(hs_acc, hs_acc + off, hs_acc_len - off);
            hs_acc_len -= off;
        }
    }

    rico_probe_secure_zero(hs_acc, 65536U);
    free(hs_acc);
    rico_probe_secure_zero(s_hs_key, sizeof(s_hs_key));
    rico_probe_secure_zero(s_hs_iv, sizeof(s_hs_iv));
    rico_probe_secure_zero(s_hs_tr, sizeof(s_hs_tr));

    if (!got_s_finished) {
        rico_probe_secure_zero(c_hs_key, sizeof(c_hs_key));
        rico_probe_secure_zero(c_hs_iv, sizeof(c_hs_iv));
        rico_probe_secure_zero(c_hs_tr, sizeof(c_hs_tr));
        rico_probe_secure_zero(hs_sec, sizeof(hs_sec));
        return RICO_PROBE_ERR_FAILED;
    }

    /* Derive Application Traffic Keys before wiping handshake secrets */
    uint8_t derived2[32], master_sec[32], c_ap_tr[32], s_ap_tr[32];
    t13_hkdf_expand_label(hs_sec, "derived", empty_hash, 32U, derived2, 32U);
    t13_hkdf_extract(derived2, k_z32, 32U, master_sec);
    t13_hkdf_expand_label(master_sec, "c ap traffic", transcript_sf, 32U, c_ap_tr, 32U);
    t13_hkdf_expand_label(master_sec, "s ap traffic", transcript_sf, 32U, s_ap_tr, 32U);
    t13_derive_key_iv(c_ap_tr, conn->c_ap_key, conn->c_ap_iv);
    t13_derive_key_iv(s_ap_tr, conn->s_ap_key, conn->s_ap_iv);

    /* Send middlebox CCS + encrypted Client Finished */
    static const uint8_t k_ccs[6] = { 0x14U, 0x03U, 0x03U, 0x00U, 0x01U, 0x01U };
    (void)t13_send_all(sock, k_ccs, sizeof(k_ccs));

    uint8_t c_fin_key[32], c_fin_msg[36];
    c_fin_msg[0] = 0x14U;
    c_fin_msg[1] = 0x00U;
    c_fin_msg[2] = 0x00U;
    c_fin_msg[3] = 0x20U;
    t13_hkdf_expand_label(c_hs_tr, "finished", NULL, 0U, c_fin_key, 32U);
    rico_v4_hmac_sha256(c_fin_key, 32U, transcript_sf, 32U, c_fin_msg + 4U);

    uint64_t c_hs_seq = 0;
    int fin_rc = t13_send_encrypted_record(sock, c_hs_key, c_hs_iv, &c_hs_seq, 0x16U, c_fin_msg, sizeof(c_fin_msg));

    rico_probe_secure_zero(c_fin_key, sizeof(c_fin_key));
    rico_probe_secure_zero(c_fin_msg, sizeof(c_fin_msg));
    rico_probe_secure_zero(c_hs_key, sizeof(c_hs_key));
    rico_probe_secure_zero(c_hs_iv, sizeof(c_hs_iv));
    rico_probe_secure_zero(c_hs_tr, sizeof(c_hs_tr));
    rico_probe_secure_zero(hs_sec, sizeof(hs_sec));
    rico_probe_secure_zero(derived2, sizeof(derived2));
    rico_probe_secure_zero(master_sec, sizeof(master_sec));
    rico_probe_secure_zero(c_ap_tr, sizeof(c_ap_tr));
    rico_probe_secure_zero(s_ap_tr, sizeof(s_ap_tr));

    if (fin_rc != RICO_PROBE_OK) {
        rico_v4_tls13_close(conn);
        t13_set_err(err_out, err_cap, "Failed sending encrypted Client Finished");
        return RICO_PROBE_ERR_FAILED;
    }

    conn->handshake_ok = true;
    return RICO_PROBE_OK;
}

int rico_v4_tls13_write(rico_v4_tls13_conn_t *conn, const uint8_t *data, size_t len) {
    if (!conn || !conn->handshake_ok || conn->closed) return -1;
    if (!data && len > 0) return -1;
    size_t sent = 0;
    while (sent < len) {
        size_t chunk = len - sent;
        if (chunk > T13_MAX_PT_CHUNK) chunk = T13_MAX_PT_CHUNK;
        if (t13_send_encrypted_record(conn->sock, conn->c_ap_key, conn->c_ap_iv, &conn->c_ap_seq,
                                      0x17U, data + sent, chunk) != RICO_PROBE_OK) {
            return -1;
        }
        sent += chunk;
    }
    return (int)sent;
}

int rico_v4_tls13_read(rico_v4_tls13_conn_t *conn, uint8_t *out, size_t out_cap) {
    if (!conn || !conn->handshake_ok || conn->closed || !out || out_cap == 0) return -1;
    if (conn->rx_off < conn->rx_len) {
        size_t avail = conn->rx_len - conn->rx_off;
        size_t cpy = (avail < out_cap) ? avail : out_cap;
        memcpy(out, conn->rx_buf + conn->rx_off, cpy);
        conn->rx_off += cpy;
        if (conn->rx_off >= conn->rx_len) {
            rico_probe_secure_zero(conn->rx_buf, sizeof(conn->rx_buf));
            conn->rx_off = 0;
            conn->rx_len = 0;
        }
        return (int)cpy;
    }

    for (;;) {
        uint8_t rtype = 0;
        size_t pt_len = 0;
        if (t13_decrypt_record(conn->sock, conn->s_ap_key, conn->s_ap_iv, &conn->s_ap_seq,
                               &rtype, conn->rx_buf, sizeof(conn->rx_buf), &pt_len) != RICO_PROBE_OK) {
            return 0;
        }
        if (rtype == 0x16U) {
            /* Ignore post-handshake NewSessionTicket */
            continue;
        }
        if (rtype == 0x15U) {
            /* Close notify or fatal alert */
            return 0;
        }
        if (rtype == 0x17U) {
            if (pt_len == 0) continue;
            size_t cpy = (pt_len < out_cap) ? pt_len : out_cap;
            memcpy(out, conn->rx_buf, cpy);
            if (cpy < pt_len) {
                conn->rx_off = cpy;
                conn->rx_len = pt_len;
            } else {
                rico_probe_secure_zero(conn->rx_buf, sizeof(conn->rx_buf));
                conn->rx_off = 0;
                conn->rx_len = 0;
            }
            return (int)cpy;
        }
        return -1;
    }
}

void rico_v4_tls13_close(rico_v4_tls13_conn_t *conn) {
    if (!conn) return;
    if (conn->handshake_ok && !conn->closed && conn->sock >= 0) {
        static const uint8_t k_close_notify[2] = { 0x01U, 0x00U };
        (void)t13_send_encrypted_record(conn->sock, conn->c_ap_key, conn->c_ap_iv,
                                        &conn->c_ap_seq, 0x15U, k_close_notify, 2U);
    }
    rico_probe_secure_zero(conn, sizeof(*conn));
    conn->closed = true;
}

int rico_v4_tls13_http_exchange(
    int sock,
    const char *target_host,
    const char *http_req,
    size_t req_len,
    rico_probe_http_response_t *out_resp)
{
    if (sock < 0 || !out_resp) return RICO_PROBE_ERR_INVALID;
    rico_v4_tls13_conn_t tls;
    if (rico_v4_tls13_connect(sock, target_host, NULL, 0U, &tls,
                              out_resp->error_msg, sizeof(out_resp->error_msg)) != RICO_PROBE_OK) {
        out_resp->timeout_or_reset = true;
        return RICO_PROBE_ERR_FAILED;
    }
    out_resp->tls_established = true;
    snprintf(out_resp->tls_version, sizeof(out_resp->tls_version), "TLSv1.3");
    snprintf(out_resp->tls_cipher, sizeof(out_resp->tls_cipher), "TLS_CHACHA20_POLY1305_SHA256");

    if (http_req && req_len > 0) {
        if (rico_v4_tls13_write(&tls, (const uint8_t *)http_req, req_len) < 0) {
            out_resp->timeout_or_reset = true;
            rico_v4_tls13_close(&tls);
            return RICO_PROBE_ERR_FAILED;
        }
    }

    size_t total = 0;
    while (total < sizeof(out_resp->resp_buf) - 1U) {
        int r = rico_v4_tls13_read(&tls, (uint8_t *)(out_resp->resp_buf + total),
                                   sizeof(out_resp->resp_buf) - 1U - total);
        if (r <= 0) break;
        total += (size_t)r;
        out_resp->resp_buf[total] = '\0';
        const char *bsep = strstr(out_resp->resp_buf, "\r\n\r\n");
        if (bsep) {
            size_t hdr_bytes = (size_t)(bsep + 4 - out_resp->resp_buf);
            if (rico_v4_has_header_ci(out_resp->resp_buf, "Content-Length")) {
                char cl_s[32] = {0};
                if (rico_v4_header_extract(out_resp->resp_buf, "Content-Length", cl_s, sizeof(cl_s))) {
                    long cl_val = strtol(cl_s, NULL, 10);
                    if (cl_val >= 0 && total >= hdr_bytes + (size_t)cl_val) break;
                }
            } else if (rico_v4_has_header_ci(out_resp->resp_buf, "Transfer-Encoding")) {
                if (strstr(bsep + 4, "0\r\n\r\n") != NULL) break;
            }
        }
    }
    out_resp->resp_len = total;
    out_resp->resp_buf[total] = '\0';
    rico_v4_tls13_close(&tls);
    return RICO_PROBE_OK;
}

void *rico_v4_tls13_open_handle(
    int sock,
    const char *server_name,
    const uint8_t *alpn_wire,
    size_t alpn_len,
    char *alpn_out,
    size_t alpn_cap,
    char *err_out,
    size_t err_cap)
{
    rico_v4_tls13_conn_t *c = (rico_v4_tls13_conn_t *)calloc(1U, sizeof(rico_v4_tls13_conn_t));
    if (!c) return NULL;
    if (rico_v4_tls13_connect(sock, server_name, alpn_wire, alpn_len, c, err_out, err_cap) != RICO_PROBE_OK) {
        rico_probe_secure_zero(c, sizeof(*c));
        free(c);
        return NULL;
    }
    if (alpn_out && alpn_cap > 0) {
        snprintf(alpn_out, alpn_cap, "%s", c->selected_alpn);
    }
    return (void *)c;
}

int rico_v4_tls13_handle_write(void *handle, const void *buf, int len) {
    if (!handle || len < 0) return -1;
    return rico_v4_tls13_write((rico_v4_tls13_conn_t *)handle, (const uint8_t *)buf, (size_t)len);
}

int rico_v4_tls13_handle_read(void *handle, void *buf, int len) {
    if (!handle || len <= 0) return -1;
    return rico_v4_tls13_read((rico_v4_tls13_conn_t *)handle, (uint8_t *)buf, (size_t)len);
}

void rico_v4_tls13_handle_free(void *handle) {
    if (!handle) return;
    rico_v4_tls13_conn_t *c = (rico_v4_tls13_conn_t *)handle;
    rico_v4_tls13_close(c);
    free(c);
}
