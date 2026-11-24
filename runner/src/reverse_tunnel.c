#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "reverse_tunnel.h"
#include "crypto.h"
#include "hal/rico_hal_time.h"
#include "hal/rico_hal_memory.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#endif

#define RICO_WS_MAX_HTTP_LINE 65536U
#define RICO_WS_MAX_HTTP_HEADERS 256U

/* Base64 encoding table */
static const char b64_table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void base64_encode(const unsigned char *src, size_t len, char *out, size_t out_max) {
    if (!out || out_max == 0) return;
    size_t i = 0, j = 0;
    while (i < len && j + 4 < out_max) {
        size_t rem = len - i;
        uint32_t octet_a = src[i++];
        uint32_t octet_b = (rem > 1) ? src[i++] : 0;
        uint32_t octet_c = (rem > 2) ? src[i++] : 0;

        uint32_t triple = (octet_a << 16) | (octet_b << 8) | octet_c;

        out[j++] = b64_table[(triple >> 18) & 0x3F];
        out[j++] = b64_table[(triple >> 12) & 0x3F];
        if (rem > 1) {
            out[j++] = b64_table[(triple >> 6) & 0x3F];
        } else {
            out[j++] = '=';
        }
        if (rem > 2) {
            out[j++] = b64_table[triple & 0x3F];
        } else {
            out[j++] = '=';
        }
    }
    out[j] = '\0';
}

/* ============================================================================
 * Standalone RFC 3174 SHA-1 (RFC 6455 Sec-WebSocket-Accept Verification Only)
 * ============================================================================ */

typedef struct {
    uint32_t state[5];
    uint64_t total_bits;
    uint8_t buf[64];
    size_t buf_len;
} rfc3174_sha1_ctx_t;

#define SHA1_ROTL32(v, b) (uint32_t)(((uint32_t)(v) << (b)) | ((uint32_t)(v) >> (32U - (b))))

static void sha1_transform(uint32_t state[5], const uint8_t block[64]) {
    uint32_t w[80];
    for (size_t i = 0; i < 16; i++) {
        size_t j = i * 4U;
        w[i] = ((uint32_t)block[j] << 24) |
               ((uint32_t)block[j + 1U] << 16) |
               ((uint32_t)block[j + 2U] << 8) |
               ((uint32_t)block[j + 3U]);
    }
    for (size_t i = 16; i < 80; i++) {
        w[i] = SHA1_ROTL32(w[i - 3U] ^ w[i - 8U] ^ w[i - 14U] ^ w[i - 16U], 1U);
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];

    for (size_t i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20U) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999U;
        } else if (i < 40U) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1U;
        } else if (i < 60U) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCU;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6U;
        }
        uint32_t temp = SHA1_ROTL32(a, 5U) + f + e + k + w[i];
        e = d;
        d = c;
        c = SHA1_ROTL32(b, 30U);
        b = a;
        a = temp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

static void rfc3174_sha1_init(rfc3174_sha1_ctx_t *ctx) {
    ctx->state[0] = 0x67452301U;
    ctx->state[1] = 0xEFCDAB89U;
    ctx->state[2] = 0x98BADCFEU;
    ctx->state[3] = 0x10325476U;
    ctx->state[4] = 0xC3D2E1F0U;
    ctx->total_bits = 0;
    ctx->buf_len = 0;
}

static void rfc3174_sha1_update(rfc3174_sha1_ctx_t *ctx, const uint8_t *data, size_t len) {
    ctx->total_bits += (uint64_t)len * 8ULL;
    size_t off = 0;

    if (ctx->buf_len > 0) {
        size_t copy_len = 64U - ctx->buf_len;
        if (copy_len > len) copy_len = len;
        memcpy(ctx->buf + ctx->buf_len, data, copy_len);
        ctx->buf_len += copy_len;
        off += copy_len;
        if (ctx->buf_len == 64U) {
            sha1_transform(ctx->state, ctx->buf);
            ctx->buf_len = 0;
        }
    }

    while (off + 64U <= len) {
        sha1_transform(ctx->state, data + off);
        off += 64U;
    }

    if (off < len) {
        size_t rem = len - off;
        memcpy(ctx->buf, data + off, rem);
        ctx->buf_len = rem;
    }
}

static void rfc3174_sha1_final(rfc3174_sha1_ctx_t *ctx, uint8_t digest[20]) {
    uint8_t pad[64] = {0};
    pad[0] = 0x80;

    uint64_t bits_be = ctx->total_bits;
    size_t pad_len = (ctx->buf_len < 56U) ? (56U - ctx->buf_len) : (120U - ctx->buf_len);

    if (pad_len <= 64U) {
        /* Safe update without altering total_bits */
        uint64_t saved_bits = ctx->total_bits;
        rfc3174_sha1_update(ctx, pad, pad_len);
        ctx->total_bits = saved_bits;
    } else {
        uint64_t saved_bits = ctx->total_bits;
        rfc3174_sha1_update(ctx, pad, 64U);
        memset(pad, 0, sizeof(pad));
        rfc3174_sha1_update(ctx, pad, pad_len - 64U);
        ctx->total_bits = saved_bits;
    }

    uint8_t len_be[8];
    for (size_t i = 0; i < 8U; i++) {
        len_be[i] = (uint8_t)((bits_be >> ((7U - i) * 8U)) & 0xFFU);
    }
    uint64_t saved_bits = ctx->total_bits;
    rfc3174_sha1_update(ctx, len_be, 8U);
    ctx->total_bits = saved_bits;

    for (size_t i = 0; i < 5U; i++) {
        digest[i * 4U]     = (uint8_t)((ctx->state[i] >> 24) & 0xFFU);
        digest[i * 4U + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xFFU);
        digest[i * 4U + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xFFU);
        digest[i * 4U + 3] = (uint8_t)(ctx->state[i] & 0xFFU);
    }
}

static void compute_websocket_accept(const char *client_key, char *out, size_t out_max) {
    static const char ws_guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    rfc3174_sha1_ctx_t ctx;
    uint8_t digest[20];

    rfc3174_sha1_init(&ctx);
    rfc3174_sha1_update(&ctx, (const uint8_t *)client_key, strlen(client_key));
    rfc3174_sha1_update(&ctx, (const uint8_t *)ws_guid, sizeof(ws_guid) - 1U);
    rfc3174_sha1_final(&ctx, digest);

    base64_encode(digest, sizeof(digest), out, out_max);
}

/* ============================================================================
 * Portable ASCII & Time Utilities
 * ============================================================================ */

static int ascii_tolower(unsigned char ch) {
    if (ch >= 'A' && ch <= 'Z') {
        return (int)(ch + ('a' - 'A'));
    }
    return (int)ch;
}

static int ascii_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        int da = ascii_tolower(ca);
        int db = ascii_tolower(cb);
        if (da != db) return da - db;
        if (ca == '\0') return 0;
    }
    return 0;
}

static int effective_timeout_ms(int timeout_ms) {
    return (timeout_ms > 0) ? timeout_ms : RICO_DEFAULT_NET_TIMEOUT_MS;
}

static int compute_rem_ms(uint64_t deadline_ms) {
    uint64_t now_ms = rico_hal_get_monotonic_ms();
    if (now_ms >= deadline_ms) {
        return -1;
    }
    uint64_t diff = deadline_ms - now_ms;
    return (diff > (uint64_t)INT_MAX) ? INT_MAX : (int)diff;
}

/* ============================================================================
 * Configuration & HTTP Line/Header Parser
 * ============================================================================ */

void reverse_tunnel_init_config(reverse_tunnel_config_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(reverse_tunnel_config_t));
    cfg->mode = REVERSE_MODE_DIRECT_TCP;
    cfg->target_port = 8443;
    cfg->proxy_port = 8080;
    cfg->timeout_ms = RICO_DEFAULT_NET_TIMEOUT_MS;
    snprintf(cfg->ws_path, sizeof(cfg->ws_path), "/wire/v3");
}

static int read_http_line(rico_socket_t sock, char *buf, size_t max_len,
                          uint64_t deadline_ms, bool *truncated)
{
    if (!buf || max_len < 2U) return RICO_NET_ERR_INVALID_ARG;
    if (truncated) *truncated = false;

    size_t idx = 0;
    size_t total_bytes = 0;

    for (;;) {
        int rem_ms = compute_rem_ms(deadline_ms);
        if (rem_ms <= 0) {
            buf[idx] = '\0';
            return RICO_NET_ERR_TIMEOUT;
        }

        uint8_t ch = 0;
        int rc = runner_socket_recv_all(sock, &ch, 1, rem_ms);
        if (rc != RICO_NET_OK) {
            buf[idx] = '\0';
            return rc;
        }

        total_bytes++;
        if (total_bytes > RICO_WS_MAX_HTTP_LINE) {
            buf[idx] = '\0';
            return RICO_NET_ERR_FRAME_BAD;
        }

        if (idx + 1U < max_len) {
            buf[idx++] = (char)ch;
        } else if (truncated) {
            *truncated = true;
        }

        if (ch == '\n') {
            break;
        }
    }

    buf[idx] = '\0';
    return (int)idx;
}

static int read_http_response_headers(rico_socket_t sock, int timeout_ms,
                                      const char *expected_ws_accept, bool *ws_accept_ok)
{
    if (ws_accept_ok) *ws_accept_ok = false;

    uint64_t deadline_ms = rico_hal_get_monotonic_ms() + (uint64_t)effective_timeout_ms(timeout_ms);
    char line[1024] = {0};
    bool truncated = false;

    int rc = read_http_line(sock, line, sizeof(line), deadline_ms, &truncated);
    if (rc < 0) return rc;
    if (rc == 0) return RICO_NET_ERR_CLOSED;
    if (truncated || strncmp(line, "HTTP/1.", 7) != 0) {
        return RICO_NET_ERR_CONNECT;
    }

    const char *sp = strchr(line, ' ');
    if (!sp) return RICO_NET_ERR_CONNECT;
    while (*sp == ' ') sp++;
    char *endptr = NULL;
    long status_long = strtol(sp, &endptr, 10);
    if (endptr == sp || status_long < 100 || status_long > 599 ||
        (*endptr != ' ' && *endptr != '\r' && *endptr != '\n' && *endptr != '\0')) {
        return RICO_NET_ERR_CONNECT;
    }

    bool seen_ws_accept = false;
    bool valid_ws_accept = false;
    bool ws_accept_conflict = false;

    for (size_t hdr_count = 0; hdr_count < RICO_WS_MAX_HTTP_HEADERS; hdr_count++) {
        truncated = false;
        rc = read_http_line(sock, line, sizeof(line), deadline_ms, &truncated);
        if (rc < 0) return rc;
        if (rc == 0) return RICO_NET_ERR_CLOSED;

        if (!truncated && (strcmp(line, "\r\n") == 0 || strcmp(line, "\n") == 0)) {
            if (ws_accept_ok) {
                *ws_accept_ok = (seen_ws_accept && valid_ws_accept && !ws_accept_conflict);
            }
            return (int)status_long;
        }

        if (truncated || expected_ws_accept == NULL) {
            continue;
        }

        char *colon = strchr(line, ':');
        if (!colon) continue;

        size_t name_len = (size_t)(colon - line);
        while (name_len > 0U) {
            if (line[name_len - 1U] != ' ' && line[name_len - 1U] != '\t') {
                break;
            }
            name_len--;
        }

        if (name_len == 20U &&
            ascii_strncasecmp(line, "Sec-WebSocket-Accept", 20U) == 0) {
            char *val = colon + 1;
            while (*val == ' ' || *val == '\t') val++;
            size_t vlen = strlen(val);
            while (vlen > 0U &&
                   (val[vlen - 1U] == '\n' || val[vlen - 1U] == '\r' ||
                    val[vlen - 1U] == ' ' || val[vlen - 1U] == '\t')) {
                val[--vlen] = '\0';
            }

            if (strcmp(val, expected_ws_accept) == 0) {
                if (!ws_accept_conflict) {
                    seen_ws_accept = true;
                    valid_ws_accept = true;
                }
            } else {
                valid_ws_accept = false;
                ws_accept_conflict = true;
            }
        }
    }

    /* Exceeded maximum header line count without blank line terminator */
    return RICO_NET_ERR_FRAME_BAD;
}

static int establish_http_connect_proxy(rico_socket_t sock, const reverse_tunnel_config_t *cfg) {
    if (strpbrk(cfg->target_host, "\r\n") != NULL ||
        strpbrk(cfg->proxy_auth_user, "\r\n") != NULL ||
        strpbrk(cfg->proxy_auth_pass, "\r\n") != NULL) {
        return RICO_NET_ERR_INVALID_ARG;
    }
    if (cfg->proxy_auth_user[0] == '\0' && cfg->proxy_auth_pass[0] != '\0') {
        return RICO_NET_ERR_INVALID_ARG;
    }

    char req[2048];
    int n = 0;

    if (cfg->proxy_auth_user[0] != '\0') {
        char creds[256];
        char b64_creds[512];
        int cn = snprintf(creds, sizeof(creds), "%s:%s", cfg->proxy_auth_user, cfg->proxy_auth_pass);
        if (cn < 0 || (size_t)cn >= sizeof(creds)) {
            rico_hal_secure_zero(creds, sizeof(creds));
            return RICO_NET_ERR_INVALID_ARG;
        }
        base64_encode((const unsigned char *)creds, strlen(creds), b64_creds, sizeof(b64_creds));

        n = snprintf(req, sizeof(req),
                     "CONNECT %s:%u HTTP/1.1\r\n"
                     "Host: %s:%u\r\n"
                     "User-Agent: Rric00-Runner/3.0\r\n"
                     "Proxy-Connection: Keep-Alive\r\n"
                     "Proxy-Authorization: Basic %s\r\n\r\n",
                     cfg->target_host, cfg->target_port,
                     cfg->target_host, cfg->target_port,
                     b64_creds);
        rico_hal_secure_zero(creds, sizeof(creds));
        rico_hal_secure_zero(b64_creds, sizeof(b64_creds));
    } else {
        n = snprintf(req, sizeof(req),
                     "CONNECT %s:%u HTTP/1.1\r\n"
                     "Host: %s:%u\r\n"
                     "User-Agent: Rric00-Runner/3.0\r\n"
                     "Proxy-Connection: Keep-Alive\r\n\r\n",
                     cfg->target_host, cfg->target_port,
                     cfg->target_host, cfg->target_port);
    }

    if (n < 0 || (size_t)n >= sizeof(req)) {
        rico_hal_secure_zero(req, sizeof(req));
        return RICO_NET_ERR_INVALID_ARG;
    }

    int io_timeout = effective_timeout_ms(cfg->timeout_ms);
    int rc = runner_socket_send_all(sock, (const uint8_t *)req, (size_t)n, io_timeout);
    rico_hal_secure_zero(req, sizeof(req));
    if (rc != RICO_NET_OK) {
        return rc;
    }

    int status = read_http_response_headers(sock, io_timeout, NULL, NULL);
    if (status != 200) {
        return RICO_NET_ERR_CONNECT;
    }

    return RICO_NET_OK;
}

static int establish_websocket_handshake(rico_socket_t sock, const reverse_tunnel_config_t *cfg) {
    const char *host_hdr = cfg->ws_host[0] != '\0' ? cfg->ws_host : cfg->target_host;
    const char *path = cfg->ws_path[0] != '\0' ? cfg->ws_path : "/wire/v3";

    if (host_hdr[0] == '\0' || path[0] != '/' ||
        strpbrk(host_hdr, "\r\n") != NULL || strpbrk(path, "\r\n") != NULL) {
        return RICO_NET_ERR_INVALID_ARG;
    }

    uint8_t ws_nonce[16];
    if (crypto_random_bytes(ws_nonce, sizeof(ws_nonce)) != 0) {
        return RICO_NET_ERR_CONNECT;
    }
    char ws_key[32];
    base64_encode(ws_nonce, sizeof(ws_nonce), ws_key, sizeof(ws_key));
    rico_hal_secure_zero(ws_nonce, sizeof(ws_nonce));
    if (strlen(ws_key) != 24U) {
        rico_hal_secure_zero(ws_key, sizeof(ws_key));
        return RICO_NET_ERR_INVALID_ARG;
    }
    char expected_accept[64];
    compute_websocket_accept(ws_key, expected_accept, sizeof(expected_accept));

    char req[2048];
    int n = snprintf(req, sizeof(req),
                     "GET %s HTTP/1.1\r\n"
                     "Host: %s:%u\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Key: %s\r\n"
                     "Sec-WebSocket-Version: 13\r\n"
                     "Origin: https://%s\r\n\r\n",
                     path, host_hdr, cfg->target_port, ws_key, host_hdr);
    rico_hal_secure_zero(ws_key, sizeof(ws_key));

    if (n < 0 || (size_t)n >= sizeof(req)) {
        rico_hal_secure_zero(req, sizeof(req));
        return RICO_NET_ERR_INVALID_ARG;
    }

    int io_timeout = effective_timeout_ms(cfg->timeout_ms);
    int rc = runner_socket_send_all(sock, (const uint8_t *)req, (size_t)n, io_timeout);
    rico_hal_secure_zero(req, sizeof(req));
    if (rc != RICO_NET_OK) {
        return rc;
    }

    bool accept_ok = false;
    int status = read_http_response_headers(sock, io_timeout, expected_accept, &accept_ok);
    if (status != 101 || !accept_ok) {
        return RICO_NET_ERR_CONNECT;
    }

    return RICO_NET_OK;
}

rico_socket_t reverse_tunnel_dial(const reverse_tunnel_config_t *cfg) {
    if (!cfg) return RICO_INVALID_SOCKET;
    if (cfg->target_host[0] == '\0' || cfg->target_port == 0) {
        return RICO_INVALID_SOCKET;
    }

    int io_timeout = effective_timeout_ms(cfg->timeout_ms);
    rico_socket_t sock = RICO_INVALID_SOCKET;

    switch (cfg->mode) {
        case REVERSE_MODE_DIRECT_TCP:
            sock = runner_socket_connect(cfg->target_host, cfg->target_port, io_timeout);
            break;

        case REVERSE_MODE_HTTP_PROXY:
            if (cfg->proxy_host[0] == '\0' || cfg->proxy_port == 0) {
                return RICO_INVALID_SOCKET;
            }
            sock = runner_socket_connect(cfg->proxy_host, cfg->proxy_port, io_timeout);
            if (sock != RICO_INVALID_SOCKET) {
                int rc = establish_http_connect_proxy(sock, cfg);
                if (rc != RICO_NET_OK) {
                    runner_socket_close(sock);
                    return RICO_INVALID_SOCKET;
                }
            }
            break;

        case REVERSE_MODE_WEBSOCKET:
            if (cfg->proxy_host[0] != '\0') {
                if (cfg->proxy_port == 0) {
                    return RICO_INVALID_SOCKET;
                }
                /* WebSocket over HTTP CONNECT proxy */
                sock = runner_socket_connect(cfg->proxy_host, cfg->proxy_port, io_timeout);
                if (sock != RICO_INVALID_SOCKET) {
                    int rc = establish_http_connect_proxy(sock, cfg);
                    if (rc != RICO_NET_OK) {
                        runner_socket_close(sock);
                        return RICO_INVALID_SOCKET;
                    }
                }
            } else {
                /* Direct WebSocket */
                sock = runner_socket_connect(cfg->target_host, cfg->target_port, io_timeout);
            }

            if (sock != RICO_INVALID_SOCKET) {
                int rc = establish_websocket_handshake(sock, cfg);
                if (rc != RICO_NET_OK) {
                    runner_socket_close(sock);
                    return RICO_INVALID_SOCKET;
                }
            }
            break;

        default:
            return RICO_INVALID_SOCKET;
    }

    return sock;
}

/* ============================================================================
 * RFC 6455 WebSocket Framing Primitives (Zero-Alloc Stack Masking)
 * ============================================================================ */

static size_t ws_encode_client_header(uint8_t first_byte, uint64_t payload_len,
                                      const uint8_t mask_key[4], uint8_t hdr[14])
{
    size_t hdr_len = 0;
    hdr[0] = first_byte;

    if (payload_len < 126ULL) {
        hdr[1] = (uint8_t)(0x80U | (uint8_t)payload_len);
        hdr_len = 2U;
    } else if (payload_len <= 65535ULL) {
        hdr[1] = 0x80U | 126U;
        hdr[2] = (uint8_t)((payload_len >> 8) & 0xFFU);
        hdr[3] = (uint8_t)(payload_len & 0xFFU);
        hdr_len = 4U;
    } else {
        hdr[1] = 0x80U | 127U;
        for (size_t i = 0; i < 8U; i++) {
            hdr[2U + i] = (uint8_t)((payload_len >> ((7U - i) * 8U)) & 0xFFU);
        }
        hdr_len = 10U;
    }

    memcpy(hdr + hdr_len, mask_key, 4U);
    return hdr_len + 4U;
}

static int ws_send_masked_segment(rico_socket_t sock, const uint8_t *data, size_t len,
                                  const uint8_t mask_key[4], size_t *mask_pos, uint64_t deadline_ms)
{
    uint8_t chunk[4096];
    size_t off = 0;
    size_t pos = mask_pos ? *mask_pos : 0U;

    while (off < len) {
        int rem_ms = compute_rem_ms(deadline_ms);
        if (rem_ms <= 0) {
            rico_hal_secure_zero(chunk, sizeof(chunk));
            return RICO_NET_ERR_TIMEOUT;
        }
        size_t n = len - off;
        if (n > sizeof(chunk)) n = sizeof(chunk);
        for (size_t i = 0; i < n; i++) {
            chunk[i] = data[off + i] ^ mask_key[(pos + i) & 3U];
        }
        int rc = runner_socket_send_all(sock, chunk, n, rem_ms);
        if (rc != RICO_NET_OK) {
            rico_hal_secure_zero(chunk, sizeof(chunk));
            return rc;
        }
        off += n;
        pos = (pos + n) & 3U;
    }

    rico_hal_secure_zero(chunk, sizeof(chunk));
    if (mask_pos) *mask_pos = pos;
    return RICO_NET_OK;
}

static int ws_send_masked_pong(rico_socket_t sock, const uint8_t *payload, size_t len, int timeout_ms) {
    if (len > 125U) len = 125U;
    uint8_t mask_key[4];
    if (crypto_random_bytes(mask_key, sizeof(mask_key)) != 0) {
        return RICO_NET_ERR_SEND;
    }
    uint8_t frame[6 + 125];
    frame[0] = 0x8A; /* FIN=1, Opcode=0x0A (Pong) */
    frame[1] = (uint8_t)(0x80U | len);
    memcpy(frame + 2, mask_key, 4U);
    for (size_t i = 0; i < len; i++) {
        frame[6U + i] = payload[i] ^ mask_key[i & 3U];
    }
    int rc = runner_socket_send_all(sock, frame, 6U + len, timeout_ms);
    rico_hal_secure_zero(frame, sizeof(frame));
    rico_hal_secure_zero(mask_key, sizeof(mask_key));
    return rc;
}

int ws_send_binary_frame(rico_socket_t sock, const uint8_t *data, size_t len, int timeout_ms) {
    if (sock == RICO_INVALID_SOCKET || (len > 0U && !data)) return RICO_NET_ERR_INVALID_ARG;

    uint8_t mask_key[4];
    if (crypto_random_bytes(mask_key, sizeof(mask_key)) != 0) {
        return RICO_NET_ERR_SEND;
    }

    int io_timeout = effective_timeout_ms(timeout_ms);
    uint64_t deadline_ms = rico_hal_get_monotonic_ms() + (uint64_t)io_timeout;
    int rem_ms = compute_rem_ms(deadline_ms);
    if (rem_ms <= 0) {
        rico_hal_secure_zero(mask_key, sizeof(mask_key));
        return RICO_NET_ERR_TIMEOUT;
    }

    uint8_t hdr[14];
    size_t hdr_len = ws_encode_client_header(0x82, (uint64_t)len, mask_key, hdr);

    int rc = runner_socket_send_all(sock, hdr, hdr_len, rem_ms);
    if (rc == RICO_NET_OK && len > 0U) {
        size_t mask_pos = 0;
        rc = ws_send_masked_segment(sock, data, len, mask_key, &mask_pos, deadline_ms);
    }

    rico_hal_secure_zero(mask_key, sizeof(mask_key));
    return rc;
}

int ws_recv_binary_frame(rico_socket_t sock, uint8_t *out_buf, size_t max_len, size_t *out_len, int timeout_ms) {
    if (sock == RICO_INVALID_SOCKET || !out_buf || !out_len) return RICO_NET_ERR_INVALID_ARG;

    int io_timeout = effective_timeout_ms(timeout_ms);
    uint64_t deadline_ms = rico_hal_get_monotonic_ms() + (uint64_t)io_timeout;

    for (;;) {
        int rem_ms = compute_rem_ms(deadline_ms);
        if (rem_ms <= 0) return RICO_NET_ERR_TIMEOUT;

        uint8_t b1_b2[2];
        int rc = runner_socket_recv_all(sock, b1_b2, 2, rem_ms);
        if (rc != RICO_NET_OK) return rc;

        bool fin = (b1_b2[0] & 0x80U) != 0;
        uint8_t opcode = b1_b2[0] & 0x0FU;
        bool is_masked = (b1_b2[1] & 0x80U) != 0;
        uint64_t payload_len = b1_b2[1] & 0x7FU;

        if (payload_len == 126ULL) {
            rem_ms = compute_rem_ms(deadline_ms);
            if (rem_ms <= 0) return RICO_NET_ERR_TIMEOUT;
            uint8_t ext[2];
            rc = runner_socket_recv_all(sock, ext, 2, rem_ms);
            if (rc != RICO_NET_OK) return rc;
            payload_len = ((uint64_t)ext[0] << 8) | (uint64_t)ext[1];
        } else if (payload_len == 127ULL) {
            rem_ms = compute_rem_ms(deadline_ms);
            if (rem_ms <= 0) return RICO_NET_ERR_TIMEOUT;
            uint8_t ext[8];
            rc = runner_socket_recv_all(sock, ext, 8, rem_ms);
            if (rc != RICO_NET_OK) return rc;
            if ((ext[0] & 0x80U) != 0) return RICO_NET_ERR_FRAME_BAD;
            payload_len = 0;
            for (int i = 0; i < 8; i++) {
                payload_len = (payload_len << 8) | (uint64_t)ext[i];
            }
        }

        uint8_t mask_key[4] = {0};
        if (is_masked) {
            rem_ms = compute_rem_ms(deadline_ms);
            if (rem_ms <= 0) return RICO_NET_ERR_TIMEOUT;
            rc = runner_socket_recv_all(sock, mask_key, 4, rem_ms);
            if (rc != RICO_NET_OK) return rc;
        }

        if (opcode == 0x08U) { /* RFC 6455 §5.5 Close control frame */
            if (!fin || payload_len > 125ULL) {
                return RICO_NET_ERR_FRAME_BAD;
            }
            if (payload_len > 0ULL) {
                uint8_t close_ctrl[125] = {0};
                rem_ms = compute_rem_ms(deadline_ms);
                if (rem_ms > 0) {
                    (void)runner_socket_recv_all(sock, close_ctrl, (size_t)payload_len, rem_ms);
                }
                rico_hal_secure_zero(close_ctrl, sizeof(close_ctrl));
            }
            *out_len = 0;
            return RICO_NET_ERR_CLOSED;
        }
        if (opcode == 0x09U || opcode == 0x0AU) { /* RFC 6455 §5.5 Ping/Pong control frames */
            if (!fin || payload_len > 125ULL) {
                return RICO_NET_ERR_FRAME_BAD;
            }
            uint8_t ctrl[125] = {0};
            if (payload_len > 0ULL) {
                rem_ms = compute_rem_ms(deadline_ms);
                if (rem_ms <= 0) return RICO_NET_ERR_TIMEOUT;
                rc = runner_socket_recv_all(sock, ctrl, (size_t)payload_len, rem_ms);
                if (rc != RICO_NET_OK) {
                    rico_hal_secure_zero(ctrl, sizeof(ctrl));
                    return rc;
                }
                if (is_masked) {
                    for (size_t i = 0; i < (size_t)payload_len; i++) {
                        ctrl[i] ^= mask_key[i & 3U];
                    }
                }
            }
            if (opcode == 0x09U) {
                rem_ms = compute_rem_ms(deadline_ms);
                if (rem_ms <= 0) {
                    rico_hal_secure_zero(ctrl, sizeof(ctrl));
                    return RICO_NET_ERR_TIMEOUT;
                }
                (void)ws_send_masked_pong(sock, ctrl, (size_t)payload_len, rem_ms);
            }
            rico_hal_secure_zero(ctrl, sizeof(ctrl));
            continue;
        }

        if (opcode != 0x02U && opcode != 0x00U && opcode != 0x01U) {
            return RICO_NET_ERR_FRAME_BAD;
        }

        if (payload_len > max_len) {
            return RICO_NET_ERR_BUFFER_OOM;
        }

        if (payload_len > 0ULL) {
            rem_ms = compute_rem_ms(deadline_ms);
            if (rem_ms <= 0) return RICO_NET_ERR_TIMEOUT;
            rc = runner_socket_recv_all(sock, out_buf, (size_t)payload_len, rem_ms);
            if (rc != RICO_NET_OK) return rc;

            if (is_masked) {
                for (size_t i = 0; i < (size_t)payload_len; i++) {
                    out_buf[i] ^= mask_key[i & 3U];
                }
            }
        }

        *out_len = (size_t)payload_len;
        return RICO_NET_OK;
    }
}

/* ============================================================================
 * WebSocket Streaming Transport Adapter (Zero-Alloc Stream Boundary Adapter)
 * ============================================================================ */

void ws_stream_init(rico_ws_stream_t *stream, rico_socket_t sock, bool is_websocket) {
    if (!stream) return;
    memset(stream, 0, sizeof(*stream));
    stream->sock = sock;
    stream->is_websocket = is_websocket;
}

int ws_stream_send_all(const rico_ws_stream_t *stream, const uint8_t *data, size_t len, int timeout_ms) {
    if (!stream || stream->sock == RICO_INVALID_SOCKET || (len > 0U && !data)) {
        return RICO_NET_ERR_INVALID_ARG;
    }
    int io_timeout = effective_timeout_ms(timeout_ms);
    if (!stream->is_websocket) {
        return runner_socket_send_all(stream->sock, data, len, io_timeout);
    }
    return ws_send_binary_frame(stream->sock, data, len, io_timeout);
}

static int ws_stream_recv_all_deadline(rico_ws_stream_t *stream, uint8_t *buf, size_t len, uint64_t deadline_ms) {
    if (!stream || stream->sock == RICO_INVALID_SOCKET || (len > 0U && !buf)) {
        return RICO_NET_ERR_INVALID_ARG;
    }
    if (len == 0U) {
        return RICO_NET_OK;
    }
    if (!stream->is_websocket) {
        int rem_ms = compute_rem_ms(deadline_ms);
        if (rem_ms <= 0) return RICO_NET_ERR_TIMEOUT;
        return runner_socket_recv_all(stream->sock, buf, len, rem_ms);
    }

    size_t received = 0;

    while (received < len) {
        if (stream->ws_frame_remaining == 0ULL) {
            int rem_ms = compute_rem_ms(deadline_ms);
            if (rem_ms <= 0) return RICO_NET_ERR_TIMEOUT;

            uint8_t b1_b2[2];
            int rc = runner_socket_recv_all(stream->sock, b1_b2, 2, rem_ms);
            if (rc != RICO_NET_OK) return rc;

            bool fin = (b1_b2[0] & 0x80U) != 0;
            uint8_t opcode = b1_b2[0] & 0x0FU;
            bool is_masked = (b1_b2[1] & 0x80U) != 0;
            uint64_t payload_len = b1_b2[1] & 0x7FU;

            if (payload_len == 126ULL) {
                rem_ms = compute_rem_ms(deadline_ms);
                if (rem_ms <= 0) return RICO_NET_ERR_TIMEOUT;
                uint8_t ext[2];
                rc = runner_socket_recv_all(stream->sock, ext, 2, rem_ms);
                if (rc != RICO_NET_OK) return rc;
                payload_len = ((uint64_t)ext[0] << 8) | (uint64_t)ext[1];
            } else if (payload_len == 127ULL) {
                rem_ms = compute_rem_ms(deadline_ms);
                if (rem_ms <= 0) return RICO_NET_ERR_TIMEOUT;
                uint8_t ext[8];
                rc = runner_socket_recv_all(stream->sock, ext, 8, rem_ms);
                if (rc != RICO_NET_OK) return rc;
                if ((ext[0] & 0x80U) != 0) return RICO_NET_ERR_FRAME_BAD;
                payload_len = 0;
                for (int i = 0; i < 8; i++) {
                    payload_len = (payload_len << 8) | (uint64_t)ext[i];
                }
            }

            uint8_t mask_key[4] = {0};
            if (is_masked) {
                rem_ms = compute_rem_ms(deadline_ms);
                if (rem_ms <= 0) return RICO_NET_ERR_TIMEOUT;
                rc = runner_socket_recv_all(stream->sock, mask_key, 4, rem_ms);
                if (rc != RICO_NET_OK) return rc;
            }

            if (opcode == 0x08U) {
                if (!fin || payload_len > 125ULL) {
                    return RICO_NET_ERR_FRAME_BAD;
                }
                if (payload_len > 0ULL) {
                    uint8_t close_ctrl[125] = {0};
                    rem_ms = compute_rem_ms(deadline_ms);
                    if (rem_ms > 0) {
                        (void)runner_socket_recv_all(stream->sock, close_ctrl, (size_t)payload_len, rem_ms);
                    }
                    rico_hal_secure_zero(close_ctrl, sizeof(close_ctrl));
                }
                return RICO_NET_ERR_CLOSED;
            }
            if (opcode == 0x09U || opcode == 0x0AU) {
                if (!fin || payload_len > 125ULL) {
                    return RICO_NET_ERR_FRAME_BAD;
                }
                uint8_t ctrl[125] = {0};
                if (payload_len > 0ULL) {
                    rem_ms = compute_rem_ms(deadline_ms);
                    if (rem_ms <= 0) return RICO_NET_ERR_TIMEOUT;
                    rc = runner_socket_recv_all(stream->sock, ctrl, (size_t)payload_len, rem_ms);
                    if (rc != RICO_NET_OK) {
                        rico_hal_secure_zero(ctrl, sizeof(ctrl));
                        return rc;
                    }
                    if (is_masked) {
                        for (size_t i = 0; i < (size_t)payload_len; i++) {
                            ctrl[i] ^= mask_key[i & 3U];
                        }
                    }
                }
                if (opcode == 0x09U) {
                    rem_ms = compute_rem_ms(deadline_ms);
                    if (rem_ms <= 0) {
                        rico_hal_secure_zero(ctrl, sizeof(ctrl));
                        return RICO_NET_ERR_TIMEOUT;
                    }
                    (void)ws_send_masked_pong(stream->sock, ctrl, (size_t)payload_len, rem_ms);
                }
                rico_hal_secure_zero(ctrl, sizeof(ctrl));
                continue;
            }

            if (opcode != 0x02U && opcode != 0x00U && opcode != 0x01U) {
                return RICO_NET_ERR_FRAME_BAD;
            }

            stream->ws_frame_remaining = payload_len;
            stream->ws_frame_masked = is_masked;
            memcpy(stream->ws_mask_key, mask_key, 4U);
            stream->ws_mask_pos = 0;
            continue;
        }

        size_t need = len - received;
        size_t chunk = need;
        if ((uint64_t)chunk > stream->ws_frame_remaining) {
            chunk = (size_t)stream->ws_frame_remaining;
        }

        int rem_ms = compute_rem_ms(deadline_ms);
        if (rem_ms <= 0) return RICO_NET_ERR_TIMEOUT;

        int rc = runner_socket_recv_all(stream->sock, buf + received, chunk, rem_ms);
        if (rc != RICO_NET_OK) return rc;

        if (stream->ws_frame_masked) {
            for (size_t i = 0; i < chunk; i++) {
                buf[received + i] ^= stream->ws_mask_key[(stream->ws_mask_pos + i) & 3U];
            }
            stream->ws_mask_pos = (uint8_t)((stream->ws_mask_pos + chunk) & 3U);
        }

        stream->ws_frame_remaining -= chunk;
        received += chunk;
    }

    return RICO_NET_OK;
}

int ws_stream_recv_all(rico_ws_stream_t *stream, uint8_t *buf, size_t len, int timeout_ms) {
    if (!stream || stream->sock == RICO_INVALID_SOCKET || (len > 0U && !buf)) {
        return RICO_NET_ERR_INVALID_ARG;
    }
    int io_timeout = effective_timeout_ms(timeout_ms);
    if (!stream->is_websocket) {
        return runner_socket_recv_all(stream->sock, buf, len, io_timeout);
    }
    if (len == 0U) {
        return RICO_NET_OK;
    }
    uint64_t deadline_ms = rico_hal_get_monotonic_ms() + (uint64_t)io_timeout;
    return ws_stream_recv_all_deadline(stream, buf, len, deadline_ms);
}

int ws_stream_send_frame_timeout(const rico_ws_stream_t *stream, const frame_header_t *hdr,
                                 const uint8_t *payload, const uint8_t *tag, int timeout_ms)
{
    if (!stream || stream->sock == RICO_INVALID_SOCKET || !hdr) return RICO_NET_ERR_INVALID_ARG;
    if (hdr->payload_length > 0U && !payload) return RICO_NET_ERR_INVALID_ARG;

    int io_timeout = effective_timeout_ms(timeout_ms);
    if (!stream->is_websocket) {
        return runner_socket_send_frame_timeout(stream->sock, hdr, payload, tag, io_timeout);
    }

    uint8_t wire_hdr[RICO_HEADER_SIZE];
    int rc = frame_header_encode(hdr, wire_hdr, sizeof(wire_hdr));
    if (rc != RICO_PROTO_OK) return RICO_NET_ERR_FRAME_BAD;

    bool has_tag = ((hdr->flags & FLAG_ENCRYPTED) != 0);
    size_t tag_len = has_tag ? RICO_AEAD_TAG_SIZE : 0U;
    if ((uint64_t)hdr->payload_length > (uint64_t)(SIZE_MAX - RICO_HEADER_SIZE - tag_len)) {
        rico_hal_secure_zero(wire_hdr, sizeof(wire_hdr));
        return RICO_NET_ERR_INVALID_ARG;
    }
    size_t total_len = RICO_HEADER_SIZE + (size_t)hdr->payload_length + tag_len;

    uint8_t mask_key[4];
    if (crypto_random_bytes(mask_key, sizeof(mask_key)) != 0) {
        rico_hal_secure_zero(wire_hdr, sizeof(wire_hdr));
        return RICO_NET_ERR_SEND;
    }

    uint64_t deadline_ms = rico_hal_get_monotonic_ms() + (uint64_t)io_timeout;
    int rem_ms = compute_rem_ms(deadline_ms);
    if (rem_ms <= 0) {
        rico_hal_secure_zero(wire_hdr, sizeof(wire_hdr));
        rico_hal_secure_zero(mask_key, sizeof(mask_key));
        return RICO_NET_ERR_TIMEOUT;
    }

    uint8_t ws_hdr[14];
    size_t ws_hdr_len = ws_encode_client_header(0x82, (uint64_t)total_len, mask_key, ws_hdr);
    rc = runner_socket_send_all(stream->sock, ws_hdr, ws_hdr_len, rem_ms);

    size_t mask_pos = 0;
    if (rc == RICO_NET_OK) {
        rc = ws_send_masked_segment(stream->sock, wire_hdr, RICO_HEADER_SIZE,
                                    mask_key, &mask_pos, deadline_ms);
    }
    if (rc == RICO_NET_OK && hdr->payload_length > 0U) {
        rc = ws_send_masked_segment(stream->sock, payload, (size_t)hdr->payload_length,
                                    mask_key, &mask_pos, deadline_ms);
    }
    if (rc == RICO_NET_OK && has_tag) {
        uint8_t zero_tag[RICO_AEAD_TAG_SIZE] = {0};
        const uint8_t *tag_to_send = tag ? tag : zero_tag;
        rc = ws_send_masked_segment(stream->sock, tag_to_send, RICO_AEAD_TAG_SIZE,
                                    mask_key, &mask_pos, deadline_ms);
    }

    rico_hal_secure_zero(wire_hdr, sizeof(wire_hdr));
    rico_hal_secure_zero(mask_key, sizeof(mask_key));
    return rc;
}

int ws_stream_send_frame(const rico_ws_stream_t *stream, const frame_header_t *hdr,
                         const uint8_t *payload, const uint8_t *tag)
{
    return ws_stream_send_frame_timeout(stream, hdr, payload, tag, RICO_DEFAULT_NET_TIMEOUT_MS);
}

int ws_stream_recv_frame(rico_ws_stream_t *stream, frame_header_t *hdr,
                         uint8_t *payload_buf, size_t max_payload,
                         uint8_t *tag_buf, int timeout_ms)
{
    if (!stream || stream->sock == RICO_INVALID_SOCKET || !hdr) return RICO_NET_ERR_INVALID_ARG;

    uint64_t deadline_ms = rico_hal_get_monotonic_ms() + (uint64_t)effective_timeout_ms(timeout_ms);

    uint8_t wire_hdr[RICO_HEADER_SIZE];
    int rc = ws_stream_recv_all_deadline(stream, wire_hdr, RICO_HEADER_SIZE, deadline_ms);
    if (rc != RICO_NET_OK) return rc;

    rc = frame_header_decode(wire_hdr, sizeof(wire_hdr), hdr);
    if (rc != RICO_PROTO_OK) return RICO_NET_ERR_FRAME_BAD;

    if (hdr->payload_length > max_payload) {
        return RICO_NET_ERR_BUFFER_OOM;
    }

    if (hdr->payload_length > 0U) {
        if (!payload_buf) return RICO_NET_ERR_INVALID_ARG;
        rc = ws_stream_recv_all_deadline(stream, payload_buf, hdr->payload_length, deadline_ms);
        if (rc != RICO_NET_OK) return rc;
    }

    if ((hdr->flags & FLAG_ENCRYPTED) != 0) {
        uint8_t tag_local[RICO_AEAD_TAG_SIZE];
        uint8_t *tag_dest = tag_buf ? tag_buf : tag_local;
        rc = ws_stream_recv_all_deadline(stream, tag_dest, RICO_AEAD_TAG_SIZE, deadline_ms);
        if (rc != RICO_NET_OK) return rc;
    } else if (tag_buf) {
        memset(tag_buf, 0, RICO_AEAD_TAG_SIZE);
    }

    return RICO_NET_OK;
}

int ws_stream_recv_frame_arena(rico_ws_stream_t *stream, frame_t *frame_out,
                               memory_arena_t *arena, int timeout_ms)
{
    if (!stream || stream->sock == RICO_INVALID_SOCKET || !frame_out) return RICO_NET_ERR_INVALID_ARG;

    uint64_t deadline_ms = rico_hal_get_monotonic_ms() + (uint64_t)effective_timeout_ms(timeout_ms);

    uint8_t wire_hdr[RICO_HEADER_SIZE];
    int rc = ws_stream_recv_all_deadline(stream, wire_hdr, RICO_HEADER_SIZE, deadline_ms);
    if (rc != RICO_NET_OK) return rc;

    rc = frame_header_decode(wire_hdr, sizeof(wire_hdr), &frame_out->header);
    if (rc != RICO_PROTO_OK) return RICO_NET_ERR_FRAME_BAD;

    uint32_t plen = frame_out->header.payload_length;
    frame_out->payload_len = plen;

    if (plen > 0U) {
        if (!arena) return RICO_NET_ERR_INVALID_ARG;
        frame_out->payload = (uint8_t *)arena_alloc(arena, plen);
        if (!frame_out->payload) return RICO_NET_ERR_BUFFER_OOM;

        rc = ws_stream_recv_all_deadline(stream, frame_out->payload, plen, deadline_ms);
        if (rc != RICO_NET_OK) return rc;
    } else {
        frame_out->payload = NULL;
    }

    if ((frame_out->header.flags & FLAG_ENCRYPTED) != 0) {
        rc = ws_stream_recv_all_deadline(stream, frame_out->tag, RICO_AEAD_TAG_SIZE, deadline_ms);
        if (rc != RICO_NET_OK) return rc;
    } else {
        memset(frame_out->tag, 0, RICO_AEAD_TAG_SIZE);
    }

    return RICO_NET_OK;
}
