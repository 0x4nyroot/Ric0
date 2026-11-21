#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "reverse_tunnel.h"
#include "hal/rico_hal_time.h"
#include "hal/rico_hal_memory.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#endif

/* Base64 encoding table */
static const char b64_table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void base64_encode(const unsigned char *src, size_t len, char *out, size_t out_max) {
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

void reverse_tunnel_init_config(reverse_tunnel_config_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(reverse_tunnel_config_t));
    cfg->mode = REVERSE_MODE_DIRECT_TCP;
    cfg->target_port = 8443;
    cfg->proxy_port = 8080;
    cfg->timeout_ms = 5000;
    snprintf(cfg->ws_path, sizeof(cfg->ws_path), "/wire/v3");
}

static int read_http_line(rico_socket_t sock, char *buf, size_t max_len, int timeout_ms) {
    size_t idx = 0;
    uint64_t start_ms = rico_hal_get_monotonic_ms();

    while (idx + 1 < max_len) {
        uint64_t elapsed = rico_hal_get_monotonic_ms() - start_ms;
        if ((int)elapsed >= timeout_ms) {
            return RICO_NET_ERR_TIMEOUT;
        }

        uint8_t ch = 0;
        int rc = runner_socket_recv_all(sock, &ch, 1, timeout_ms - (int)elapsed);
        if (rc != RICO_NET_OK) return rc;

        buf[idx++] = (char)ch;
        if (ch == '\n') {
            break;
        }
    }
    buf[idx] = '\0';
    return (int)idx;
}

static int read_http_response_status(rico_socket_t sock, int timeout_ms) {
    char line[1024] = {0};
    int rc = read_http_line(sock, line, sizeof(line), timeout_ms);
    if (rc <= 0) return rc;

    /* Parse status code from e.g. "HTTP/1.1 200 Connection established" */
    const char *p = line;
    while (*p != '\0' && *p != ' ' && *p != '\t') {
        p++;
    }
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    char *endptr = NULL;
    long parsed_status = strtol(p, &endptr, 10);
    if (p == line || endptr == p || (*endptr != '\0' && *endptr != ' ' && *endptr != '\r' && *endptr != '\n') ||
        parsed_status < 100 || parsed_status > 599) {
        return RICO_NET_ERR_FRAME_BAD;
    }
    int status_code = (int)parsed_status;

    /* Consume remaining headers until empty line \r\n */
    while (1) {
        rc = read_http_line(sock, line, sizeof(line), timeout_ms);
        if (rc <= 0) break;
        if (strcmp(line, "\r\n") == 0 || strcmp(line, "\n") == 0) {
            break;
        }
    }

    return status_code;
}

static int establish_http_connect_proxy(rico_socket_t sock, const reverse_tunnel_config_t *cfg) {
    char req[2048];
    int n = 0;

    if (cfg->proxy_auth_user[0] != '\0') {
        char creds[256];
        char b64_creds[512];
        snprintf(creds, sizeof(creds), "%s:%s", cfg->proxy_auth_user, cfg->proxy_auth_pass);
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

    int rc = runner_socket_send_all(sock, (const uint8_t *)req, (size_t)n, cfg->timeout_ms);
    rico_hal_secure_zero(req, sizeof(req));
    if (rc != RICO_NET_OK) {
        return rc;
    }

    int status = read_http_response_status(sock, cfg->timeout_ms);
    if (status != 200) {
        return RICO_NET_ERR_CONNECT;
    }

    return RICO_NET_OK;
}

static int establish_websocket_handshake(rico_socket_t sock, const reverse_tunnel_config_t *cfg) {
    char req[2048];
    const char *host_hdr = cfg->ws_host[0] != '\0' ? cfg->ws_host : cfg->target_host;
    const char *path = cfg->ws_path[0] != '\0' ? cfg->ws_path : "/wire/v3";

    int n = snprintf(req, sizeof(req),
                     "GET %s HTTP/1.1\r\n"
                     "Host: %s:%u\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                     "Sec-WebSocket-Version: 13\r\n"
                     "Origin: https://%s\r\n\r\n",
                     path, host_hdr, cfg->target_port, host_hdr);

    if (n < 0 || (size_t)n >= sizeof(req)) {
        return RICO_NET_ERR_INVALID_ARG;
    }

    int rc = runner_socket_send_all(sock, (const uint8_t *)req, (size_t)n, cfg->timeout_ms);
    if (rc != RICO_NET_OK) {
        return rc;
    }

    int status = read_http_response_status(sock, cfg->timeout_ms);
    if (status != 101) {
        return RICO_NET_ERR_CONNECT;
    }

    return RICO_NET_OK;
}

rico_socket_t reverse_tunnel_dial(const reverse_tunnel_config_t *cfg) {
    if (!cfg) return RICO_INVALID_SOCKET;

    rico_socket_t sock = RICO_INVALID_SOCKET;

    switch (cfg->mode) {
        case REVERSE_MODE_DIRECT_TCP:
            sock = runner_socket_connect(cfg->target_host, cfg->target_port, cfg->timeout_ms);
            break;

        case REVERSE_MODE_HTTP_PROXY:
            if (cfg->proxy_host[0] == '\0' || cfg->proxy_port == 0) {
                return RICO_INVALID_SOCKET;
            }
            sock = runner_socket_connect(cfg->proxy_host, cfg->proxy_port, cfg->timeout_ms);
            if (sock != RICO_INVALID_SOCKET) {
                int rc = establish_http_connect_proxy(sock, cfg);
                if (rc != RICO_NET_OK) {
                    runner_socket_close(sock);
                    return RICO_INVALID_SOCKET;
                }
            }
            break;

        case REVERSE_MODE_WEBSOCKET:
            if (cfg->proxy_host[0] != '\0' && cfg->proxy_port > 0) {
                /* WebSocket over HTTP CONNECT proxy */
                sock = runner_socket_connect(cfg->proxy_host, cfg->proxy_port, cfg->timeout_ms);
                if (sock != RICO_INVALID_SOCKET) {
                    int rc = establish_http_connect_proxy(sock, cfg);
                    if (rc != RICO_NET_OK) {
                        runner_socket_close(sock);
                        return RICO_INVALID_SOCKET;
                    }
                }
            } else {
                /* Direct WebSocket */
                sock = runner_socket_connect(cfg->target_host, cfg->target_port, cfg->timeout_ms);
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
 * RFC 6455 WebSocket Framing Primitives
 * ============================================================================ */

int ws_send_binary_frame(rico_socket_t sock, const uint8_t *data, size_t len, int timeout_ms) {
    if (sock == RICO_INVALID_SOCKET || (len > 0 && !data)) return RICO_NET_ERR_INVALID_ARG;

    uint8_t hdr[14];
    size_t hdr_len = 0;

    /* Opcode 0x02 = Binary, FIN bit = 0x80 */
    hdr[0] = 0x82;

    /* Client frames MUST be masked (0x80 flag in byte 1) */
    if (len < 126) {
        hdr[1] = 0x80 | (uint8_t)len;
        hdr_len = 2;
    } else if (len <= 65535) {
        hdr[1] = 0x80 | 126;
        hdr[2] = (uint8_t)((len >> 8) & 0xFF);
        hdr[3] = (uint8_t)(len & 0xFF);
        hdr_len = 4;
    } else {
        hdr[1] = 0x80 | 127;
        for (int i = 0; i < 8; i++) {
            hdr[2 + i] = (uint8_t)((len >> ((7 - i) * 8)) & 0xFF);
        }
        hdr_len = 10;
    }

    /* Generate 4-byte masking key */
    const uint8_t mask_key[4] = {0x1A, 0x2B, 0x3C, 0x4D};
    memcpy(hdr + hdr_len, mask_key, 4);
    hdr_len += 4;

    /* Send WebSocket Header */
    int rc = runner_socket_send_all(sock, hdr, hdr_len, timeout_ms);
    if (rc != RICO_NET_OK) return rc;

    if (len == 0) return RICO_NET_OK;

    /* Mask payload and transmit */
    uint8_t *masked = (uint8_t *)malloc(len);
    if (!masked) return RICO_NET_ERR_BUFFER_OOM;

    for (size_t i = 0; i < len; i++) {
        masked[i] = data[i] ^ mask_key[i % 4];
    }

    rc = runner_socket_send_all(sock, masked, len, timeout_ms);
    rico_hal_secure_zero(masked, len);
    free(masked);
    return rc;
}

static int ws_send_masked_pong(rico_socket_t sock, const uint8_t *payload, size_t len, int timeout_ms) {
    if (len > 125) len = 125;
    const uint8_t mask_key[4] = {0x1A, 0x2B, 0x3C, 0x4D};
    uint8_t frame[6 + 125];
    frame[0] = 0x8A; /* FIN=1, Opcode=0x0A (Pong) */
    frame[1] = (uint8_t)(0x80 | len);
    memcpy(frame + 2, mask_key, 4);
    for (size_t i = 0; i < len; i++) {
        frame[6 + i] = payload[i] ^ mask_key[i % 4];
    }
    return runner_socket_send_all(sock, frame, 6 + len, timeout_ms);
}

int ws_recv_binary_frame(rico_socket_t sock, uint8_t *out_buf, size_t max_len, size_t *out_len, int timeout_ms) {
    if (sock == RICO_INVALID_SOCKET || !out_buf || !out_len) return RICO_NET_ERR_INVALID_ARG;

    for (;;) {
        uint8_t b1_b2[2];
        int rc = runner_socket_recv_all(sock, b1_b2, 2, timeout_ms);
        if (rc != RICO_NET_OK) return rc;

        uint8_t opcode = b1_b2[0] & 0x0F;
        bool is_masked = (b1_b2[1] & 0x80) != 0;
        uint64_t payload_len = b1_b2[1] & 0x7F;

        if (payload_len == 126) {
            uint8_t ext[2];
            rc = runner_socket_recv_all(sock, ext, 2, timeout_ms);
            if (rc != RICO_NET_OK) return rc;
            payload_len = ((uint64_t)ext[0] << 8) | (uint64_t)ext[1];
        } else if (payload_len == 127) {
            uint8_t ext[8];
            rc = runner_socket_recv_all(sock, ext, 8, timeout_ms);
            if (rc != RICO_NET_OK) return rc;
            payload_len = 0;
            for (int i = 0; i < 8; i++) {
                payload_len = (payload_len << 8) | (uint64_t)ext[i];
            }
        }

        if (payload_len > max_len) {
            return RICO_NET_ERR_BUFFER_OOM;
        }

        uint8_t mask_key[4] = {0};
        if (is_masked) {
            rc = runner_socket_recv_all(sock, mask_key, 4, timeout_ms);
            if (rc != RICO_NET_OK) return rc;
        }

        if (payload_len > 0) {
            rc = runner_socket_recv_all(sock, out_buf, (size_t)payload_len, timeout_ms);
            if (rc != RICO_NET_OK) return rc;

            if (is_masked) {
                for (size_t i = 0; i < (size_t)payload_len; i++) {
                    out_buf[i] ^= mask_key[i % 4];
                }
            }
        }

        if (opcode == 0x08) { /* RFC 6455 Close frame */
            *out_len = 0;
            return RICO_NET_ERR_CLOSED;
        }
        if (opcode == 0x09) { /* RFC 6455 Ping -> reply Pong and continue */
            (void)ws_send_masked_pong(sock, out_buf, (size_t)payload_len, timeout_ms);
            continue;
        }
        if (opcode == 0x0A) { /* RFC 6455 Pong -> ignore and continue */
            continue;
        }

        *out_len = (size_t)payload_len;
        return RICO_NET_OK;
    }
}
