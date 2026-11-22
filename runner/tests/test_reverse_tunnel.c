#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "reverse_tunnel.h"
#include "hal/rico_hal_time.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <assert.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static void test_b64_encode(const uint8_t *src, size_t len, char *out, size_t out_max) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, j = 0;
    while (i < len && j + 4 < out_max) {
        size_t rem = len - i;
        uint32_t a = src[i++];
        uint32_t b = (rem > 1U) ? src[i++] : 0U;
        uint32_t c = (rem > 2U) ? src[i++] : 0U;
        uint32_t triple = (a << 16) | (b << 8) | c;
        out[j++] = tbl[(triple >> 18) & 0x3FU];
        out[j++] = tbl[(triple >> 12) & 0x3FU];
        out[j++] = (rem > 1U) ? tbl[(triple >> 6) & 0x3FU] : '=';
        out[j++] = (rem > 2U) ? tbl[triple & 0x3FU] : '=';
    }
    out[j] = '\0';
}

#define TEST_ROTL32(v, b) (uint32_t)(((uint32_t)(v) << (b)) | ((uint32_t)(v) >> (32U - (b))))

static void test_sha1(const uint8_t *msg, size_t len, uint8_t digest[20]) {
    uint32_t h[5] = {0x67452301U, 0xEFCDAB89U, 0x98BADCFEU, 0x10325476U, 0xC3D2E1F0U};
    size_t padded_len = ((len + 8U) / 64U + 1U) * 64U;
    uint8_t *buf = (uint8_t *)calloc(1, padded_len);
    assert(buf != NULL);
    if (len > 0U) memcpy(buf, msg, len);
    buf[len] = 0x80U;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) {
        buf[padded_len - 1U - (size_t)i] = (uint8_t)((bit_len >> (i * 8)) & 0xFFU);
    }

    for (size_t off = 0; off < padded_len; off += 64U) {
        uint32_t w[80];
        for (size_t t = 0; t < 16U; t++) {
            size_t k = off + t * 4U;
            w[t] = ((uint32_t)buf[k] << 24) | ((uint32_t)buf[k + 1U] << 16) |
                   ((uint32_t)buf[k + 2U] << 8) | (uint32_t)buf[k + 3U];
        }
        for (size_t t = 16U; t < 80U; t++) {
            w[t] = TEST_ROTL32(w[t - 3U] ^ w[t - 8U] ^ w[t - 14U] ^ w[t - 16U], 1);
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (size_t t = 0; t < 80U; t++) {
            uint32_t f, k;
            if (t < 20U) {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999U;
            } else if (t < 40U) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1U;
            } else if (t < 60U) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCU;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6U;
            }
            uint32_t temp = TEST_ROTL32(a, 5) + f + e + k + w[t];
            e = d;
            d = c;
            c = TEST_ROTL32(b, 30);
            b = a;
            a = temp;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    }
    free(buf);
    for (size_t i = 0; i < 5U; i++) {
        digest[i * 4U] = (uint8_t)((h[i] >> 24) & 0xFFU);
        digest[i * 4U + 1U] = (uint8_t)((h[i] >> 16) & 0xFFU);
        digest[i * 4U + 2U] = (uint8_t)((h[i] >> 8) & 0xFFU);
        digest[i * 4U + 3U] = (uint8_t)(h[i] & 0xFFU);
    }
}

static bool extract_ws_accept_from_request(const char *req_buf, char *out_accept, size_t out_max) {
    const char *needle = "Sec-WebSocket-Key:";
    size_t nlen = strlen(needle);
    for (const char *p = req_buf; *p != '\0'; p++) {
        if ((p == req_buf || p[-1] == '\n') && strncmp(p, needle, nlen) == 0) {
            const char *v = p + nlen;
            while (*v == ' ' || *v == '\t') v++;
            char key[128] = {0};
            size_t ki = 0;
            while (*v != '\0' && *v != '\r' && *v != '\n' && ki + 1U < sizeof(key)) {
                key[ki++] = *v++;
            }
            while (ki > 0U && (key[ki - 1U] == ' ' || key[ki - 1U] == '\t')) {
                key[--ki] = '\0';
            }
            static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
            char combined[192];
            int cn = snprintf(combined, sizeof(combined), "%s%s", key, guid);
            if (cn <= 0 || (size_t)cn >= sizeof(combined)) return false;
            uint8_t digest[20];
            test_sha1((const uint8_t *)combined, (size_t)cn, digest);
            test_b64_encode(digest, sizeof(digest), out_accept, out_max);
            return strlen(out_accept) > 0U;
        }
    }
    return false;
}

static ssize_t recv_http_request_headers(int fd, char *buf, size_t cap) {
    size_t total = 0;
    while (total + 1U < cap) {
        ssize_t n = recv(fd, buf + total, cap - 1U - total, 0);
        if (n <= 0) break;
        total += (size_t)n;
        buf[total] = '\0';
        if (strstr(buf, "\r\n\r\n") != NULL) break;
    }
    return (ssize_t)total;
}

/* Mock server context */
typedef struct {
    int port;
    int listen_fd;
    pthread_t thread;
    const char *response_headers;
    bool require_auth;
    bool auth_succeeded;
    bool dynamic_ws_accept;
    bool corrupt_ws_accept;
} mock_server_t;

static void *mock_server_thread(void *arg) {
    mock_server_t *srv = (mock_server_t *)arg;
    struct sockaddr_in client_addr;
    socklen_t addrlen = sizeof(client_addr);

    int client_fd = accept(srv->listen_fd, (struct sockaddr *)&client_addr, &addrlen);
    if (client_fd < 0) return NULL;

    char req_buf[4096] = {0};
    ssize_t n = recv_http_request_headers(client_fd, req_buf, sizeof(req_buf));
    if (n > 0) {
        if (srv->require_auth) {
            if (strstr(req_buf, "Proxy-Authorization: Basic cmljbzpjMmNyZWQ=") != NULL) {
                srv->auth_succeeded = true;
                const char *ok = "HTTP/1.1 200 Connection established\r\nProxy-Agent: Rric00-Mock\r\n\r\n";
                send(client_fd, ok, strlen(ok), 0);
            } else {
                const char *unauth = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Rric00\"\r\n\r\n";
                send(client_fd, unauth, strlen(unauth), 0);
            }
        } else if (srv->dynamic_ws_accept) {
            char ws_accept[64] = {0};
            if (extract_ws_accept_from_request(req_buf, ws_accept, sizeof(ws_accept))) {
                if (srv->corrupt_ws_accept) {
                    ws_accept[0] = (ws_accept[0] == 'X') ? 'Y' : 'X';
                }
                char resp[512];
                int rn = snprintf(resp, sizeof(resp),
                                  "HTTP/1.1 101 Switching Protocols\r\n"
                                  "Upgrade: websocket\r\n"
                                  "Connection: Upgrade\r\n"
                                  "Sec-WebSocket-Accept: %s\r\n\r\n",
                                  ws_accept);
                if (rn > 0 && (size_t)rn < sizeof(resp)) {
                    send(client_fd, resp, (size_t)rn, 0);
                }
            }
        } else if (srv->response_headers) {
            send(client_fd, srv->response_headers, strlen(srv->response_headers), 0);
        }
    }

    close(client_fd);
    return NULL;
}

static mock_server_t *start_mock_server_opts(const char *response_headers, bool require_auth,
                                             bool dynamic_ws_accept, bool corrupt_ws_accept) {
    mock_server_t *srv = (mock_server_t *)calloc(1, sizeof(mock_server_t));
    srv->response_headers = response_headers;
    srv->require_auth = require_auth;
    srv->dynamic_ws_accept = dynamic_ws_accept;
    srv->corrupt_ws_accept = corrupt_ws_accept;

    srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0; // OS chooses ephemeral port

    bind(srv->listen_fd, (struct sockaddr *)&sin, sizeof(sin));
    listen(srv->listen_fd, 5);

    socklen_t len = sizeof(sin);
    getsockname(srv->listen_fd, (struct sockaddr *)&sin, &len);
    srv->port = ntohs(sin.sin_port);

    pthread_create(&srv->thread, NULL, mock_server_thread, srv);
    return srv;
}

static mock_server_t *start_mock_server(const char *response_headers, bool require_auth) {
    return start_mock_server_opts(response_headers, require_auth, false, false);
}

static void stop_mock_server(mock_server_t *srv) {
    if (!srv) return;
    pthread_join(srv->thread, NULL);
    close(srv->listen_fd);
    free(srv);
}

static void test_config_defaults(void) {
    printf("  [TEST] Reverse Tunnel: Configuration defaults...\n");
    reverse_tunnel_config_t cfg;
    reverse_tunnel_init_config(&cfg);

    assert(cfg.mode == REVERSE_MODE_DIRECT_TCP);
    assert(cfg.target_port == 8443);
    assert(cfg.proxy_port == 8080);
    assert(cfg.timeout_ms == 5000);
    assert(strcmp(cfg.ws_path, "/wire/v3") == 0);
    printf("    -> Config initialized cleanly (PASS)\n");
}

static void test_ws_framing_roundtrip(void) {
    printf("  [TEST] Reverse Tunnel: RFC 6455 WebSocket binary framing roundtrip...\n");
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    const char *payload = "Rric00-WireProtocol-Encapsulated-Frame-Data-12345";
    size_t plen = strlen(payload);

    int rc = ws_send_binary_frame(sv[0], (const uint8_t *)payload, plen, 1000);
    assert(rc == RICO_NET_OK);

    uint8_t rx_buf[256];
    size_t rx_len = 0;
    rc = ws_recv_binary_frame(sv[1], rx_buf, sizeof(rx_buf), &rx_len, 1000);
    assert(rc == RICO_NET_OK);
    assert(rx_len == plen);
    assert(memcmp(rx_buf, payload, plen) == 0);

    close(sv[0]);
    close(sv[1]);
    printf("    -> Masked WebSocket binary frame encoded and decoded identically (PASS)\n");
}

static void test_ws_control_frames_ping_pong_and_close(void) {
    printf("  [TEST] Reverse Tunnel: RFC 6455 Ping/Pong control frames & Close frame handling...\n");
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    /* 1. Server sends unmasked Ping (0x89, len=4, "PING"), unmasked Pong (0x8A, len=0), then unmasked Binary (0x82, len=7, "WIRE_V3") */
    const uint8_t server_stream[] = {
        0x89, 0x04, 'P', 'I', 'N', 'G',
        0x8A, 0x00,
        0x82, 0x07, 'W', 'I', 'R', 'E', '_', 'V', '3'
    };
    assert(send(sv[0], server_stream, sizeof(server_stream), 0) == (ssize_t)sizeof(server_stream));

    uint8_t rx_buf[64] = {0};
    size_t rx_len = 0;
    int rc = ws_recv_binary_frame(sv[1], rx_buf, sizeof(rx_buf), &rx_len, 1000);
    assert(rc == RICO_NET_OK);
    assert(rx_len == 7);
    assert(memcmp(rx_buf, "WIRE_V3", 7) == 0);

    /* Verify C runner automatically sent a masked Pong (0x8A) echoing "PING" back to server */
    uint8_t raw_pong[10] = {0};
    assert(recv(sv[0], raw_pong, sizeof(raw_pong), 0) == 10);
    assert(raw_pong[0] == 0x8A); /* FIN + Pong */
    assert(raw_pong[1] == (0x80 | 4)); /* Masked, len=4 */
    for (int i = 0; i < 4; i++) {
        assert((raw_pong[6 + i] ^ raw_pong[2 + i]) == server_stream[2 + i]);
    }

    /* 2. Server sends Close frame (0x88, len=2, status 1000) -> ws_recv_binary_frame must return RICO_NET_ERR_CLOSED */
    const uint8_t close_frame[] = {0x88, 0x02, 0x03, 0xE8};
    assert(send(sv[0], close_frame, sizeof(close_frame), 0) == (ssize_t)sizeof(close_frame));
    rc = ws_recv_binary_frame(sv[1], rx_buf, sizeof(rx_buf), &rx_len, 1000);
    assert(rc == RICO_NET_ERR_CLOSED);

    close(sv[0]);
    close(sv[1]);
    printf("    -> RFC 6455 Ping->masked Pong auto-reply and Close frame handling verified (PASS)\n");
}

static void test_http_connect_proxy_success(void) {
    printf("  [TEST] Reverse Tunnel: HTTP CONNECT proxy tunnel establishment...\n");
    mock_server_t *srv = start_mock_server("HTTP/1.1 200 Connection established\r\nProxy-Agent: Mock\r\n\r\n", false);

    reverse_tunnel_config_t cfg;
    reverse_tunnel_init_config(&cfg);
    cfg.mode = REVERSE_MODE_HTTP_PROXY;
    snprintf(cfg.proxy_host, sizeof(cfg.proxy_host), "127.0.0.1");
    cfg.proxy_port = (uint16_t)srv->port;
    snprintf(cfg.target_host, sizeof(cfg.target_host), "c2.rric00.internal");
    cfg.target_port = 8443;
    cfg.timeout_ms = 2000;

    int fd = reverse_tunnel_dial(&cfg);
    assert(fd >= 0);
    close(fd);

    stop_mock_server(srv);
    printf("    -> HTTP/1.1 200 Connection established verified (PASS)\n");
}

static void test_http_connect_proxy_authenticated(void) {
    printf("  [TEST] Reverse Tunnel: Authenticated HTTP CONNECT proxy (Basic Auth)...\n");
    mock_server_t *srv = start_mock_server(NULL, true);

    reverse_tunnel_config_t cfg;
    reverse_tunnel_init_config(&cfg);
    cfg.mode = REVERSE_MODE_HTTP_PROXY;
    snprintf(cfg.proxy_host, sizeof(cfg.proxy_host), "127.0.0.1");
    cfg.proxy_port = (uint16_t)srv->port;
    snprintf(cfg.target_host, sizeof(cfg.target_host), "c2.rric00.internal");
    cfg.target_port = 8443;
    snprintf(cfg.proxy_auth_user, sizeof(cfg.proxy_auth_user), "rico");
    snprintf(cfg.proxy_auth_pass, sizeof(cfg.proxy_auth_pass), "c2cred");
    cfg.timeout_ms = 2000;

    int fd = reverse_tunnel_dial(&cfg);
    assert(fd >= 0);
    assert(srv->auth_succeeded == true);
    close(fd);

    stop_mock_server(srv);
    printf("    -> Proxy-Authorization: Basic header verified (PASS)\n");
}

static void test_http_connect_proxy_fail_closed_407(void) {
    printf("  [TEST] Reverse Tunnel: Proxy 407 Unauthorized fail-closed rejection...\n");
    mock_server_t *srv = start_mock_server(NULL, true);

    reverse_tunnel_config_t cfg;
    reverse_tunnel_init_config(&cfg);
    cfg.mode = REVERSE_MODE_HTTP_PROXY;
    snprintf(cfg.proxy_host, sizeof(cfg.proxy_host), "127.0.0.1");
    cfg.proxy_port = (uint16_t)srv->port;
    snprintf(cfg.target_host, sizeof(cfg.target_host), "c2.rric00.internal");
    cfg.target_port = 8443;
    snprintf(cfg.proxy_auth_user, sizeof(cfg.proxy_auth_user), "wrong_user");
    snprintf(cfg.proxy_auth_pass, sizeof(cfg.proxy_auth_pass), "wrong_pass");
    cfg.timeout_ms = 2000;

    int fd = reverse_tunnel_dial(&cfg);
    assert(fd == RICO_INVALID_SOCKET);
    assert(srv->auth_succeeded == false);

    stop_mock_server(srv);
    printf("    -> Proxy 407 Authentication Required rejected fail-closed (PASS)\n");
}

static void *proxied_ws_server_thread(void *arg) {
    mock_server_t *srv = (mock_server_t *)arg;
    struct sockaddr_in client_addr;
    socklen_t addrlen = sizeof(client_addr);
    int client_fd = accept(srv->listen_fd, (struct sockaddr *)&client_addr, &addrlen);
    if (client_fd < 0) return NULL;

    char req_buf[2048] = {0};
    ssize_t n = recv_http_request_headers(client_fd, req_buf, sizeof(req_buf));
    if (n > 0 && strstr(req_buf, "CONNECT ") != NULL && strstr(req_buf, "Proxy-Authorization: Basic ") != NULL) {
        const char *ok = "HTTP/1.1 200 Connection established\r\nProxy-Agent: Rric00-SSLBump\r\n\r\n";
        send(client_fd, ok, strlen(ok), 0);

        memset(req_buf, 0, sizeof(req_buf));
        n = recv_http_request_headers(client_fd, req_buf, sizeof(req_buf));
        char ws_accept[64] = {0};
        if (n > 0 && strstr(req_buf, "Upgrade: websocket") != NULL &&
            extract_ws_accept_from_request(req_buf, ws_accept, sizeof(ws_accept))) {
            srv->auth_succeeded = true;
            char ws_ok[512];
            int wn = snprintf(ws_ok, sizeof(ws_ok),
                              "HTTP/1.1 101 Switching Protocols\r\n"
                              "Upgrade: websocket\r\n"
                              "Connection: Upgrade\r\n"
                              "Sec-WebSocket-Accept: %s\r\n\r\n",
                              ws_accept);
            if (wn > 0 && (size_t)wn < sizeof(ws_ok)) {
                send(client_fd, ws_ok, (size_t)wn, 0);
            }

            /* Echo one 16-bit extended (>126 bytes) WebSocket binary frame */
            uint8_t frame_buf[1024];
            size_t frame_len = 0;
            if (ws_recv_binary_frame(client_fd, frame_buf, sizeof(frame_buf), &frame_len, 2000) == RICO_NET_OK) {
                ws_send_binary_frame(client_fd, frame_buf, frame_len, 2000);
            }
        }
    }
    close(client_fd);
    return NULL;
}

static void test_proxied_websocket_extended_frame_stream(void) {
    printf("  [TEST] Reverse Tunnel: Chained HTTP CONNECT Proxy + WebSocket Upgrade + 512B Extended Binary Frame...\n");
    mock_server_t *srv = (mock_server_t *)calloc(1, sizeof(mock_server_t));
    srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    bind(srv->listen_fd, (struct sockaddr *)&sin, sizeof(sin));
    listen(srv->listen_fd, 5);
    socklen_t slen = sizeof(sin);
    getsockname(srv->listen_fd, (struct sockaddr *)&sin, &slen);
    srv->port = ntohs(sin.sin_port);
    pthread_create(&srv->thread, NULL, proxied_ws_server_thread, srv);

    reverse_tunnel_config_t cfg;
    reverse_tunnel_init_config(&cfg);
    cfg.mode = REVERSE_MODE_WEBSOCKET;
    snprintf(cfg.proxy_host, sizeof(cfg.proxy_host), "127.0.0.1");
    cfg.proxy_port = (uint16_t)srv->port;
    snprintf(cfg.proxy_auth_user, sizeof(cfg.proxy_auth_user), "rico");
    snprintf(cfg.proxy_auth_pass, sizeof(cfg.proxy_auth_pass), "c2cred");
    snprintf(cfg.target_host, sizeof(cfg.target_host), "gateway.rric00.internal");
    cfg.target_port = 443;
    cfg.timeout_ms = 2000;

    int fd = reverse_tunnel_dial(&cfg);
    assert(fd >= 0);
    assert(srv->auth_succeeded == true);

    uint8_t tx_payload[512];
    for (size_t i = 0; i < sizeof(tx_payload); i++) {
        tx_payload[i] = (uint8_t)((i * 37 + 13) & 0xFF);
    }
    assert(ws_send_binary_frame(fd, tx_payload, sizeof(tx_payload), 2000) == RICO_NET_OK);

    uint8_t rx_payload[512] = {0};
    size_t rx_len = 0;
    assert(ws_recv_binary_frame(fd, rx_payload, sizeof(rx_payload), &rx_len, 2000) == RICO_NET_OK);
    assert(rx_len == sizeof(tx_payload));
    assert(memcmp(tx_payload, rx_payload, sizeof(tx_payload)) == 0);

    close(fd);
    stop_mock_server(srv);
    printf("    -> Chained Proxy CONNECT + WebSocket Upgrade + 512B extended binary frame verified (PASS)\n");
}

static void test_websocket_upgrade_handshake(void) {
    printf("  [TEST] Reverse Tunnel: Direct WebSocket Upgrade (RFC 6455 101 Switching Protocols)...\n");
    mock_server_t *srv = start_mock_server_opts(NULL, false, true, false);

    reverse_tunnel_config_t cfg;
    reverse_tunnel_init_config(&cfg);
    cfg.mode = REVERSE_MODE_WEBSOCKET;
    snprintf(cfg.target_host, sizeof(cfg.target_host), "127.0.0.1");
    cfg.target_port = (uint16_t)srv->port;
    cfg.timeout_ms = 2000;

    int fd = reverse_tunnel_dial(&cfg);
    assert(fd >= 0);
    close(fd);

    stop_mock_server(srv);
    printf("    -> WebSocket Upgrade 101 Switching Protocols handshake verified (PASS)\n");
}

static void test_websocket_rejects_bad_or_missing_accept(void) {
    printf("  [TEST] Reverse Tunnel: WebSocket fail-closed Sec-WebSocket-Accept validation...\n");

    const char *missing_accept =
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n\r\n";
    mock_server_t *srv1 = start_mock_server(missing_accept, false);
    reverse_tunnel_config_t cfg;
    reverse_tunnel_init_config(&cfg);
    cfg.mode = REVERSE_MODE_WEBSOCKET;
    snprintf(cfg.target_host, sizeof(cfg.target_host), "127.0.0.1");
    cfg.target_port = (uint16_t)srv1->port;
    cfg.timeout_ms = 2000;
    assert(reverse_tunnel_dial(&cfg) == RICO_INVALID_SOCKET);
    stop_mock_server(srv1);

    const char *wrong_accept =
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: invalidAcceptHashValue123456==\r\n\r\n";
    mock_server_t *srv2 = start_mock_server(wrong_accept, false);
    cfg.target_port = (uint16_t)srv2->port;
    assert(reverse_tunnel_dial(&cfg) == RICO_INVALID_SOCKET);
    stop_mock_server(srv2);

    const char *premature_eof =
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
    mock_server_t *srv3 = start_mock_server(premature_eof, false);
    cfg.target_port = (uint16_t)srv3->port;
    assert(reverse_tunnel_dial(&cfg) == RICO_INVALID_SOCKET);
    stop_mock_server(srv3);

    printf("    -> Missing, mismatched, and premature-EOF HTTP 101 rejected fail-closed (PASS)\n");
}

static void send_unmasked_ws_frame(int fd, uint8_t first_byte, const uint8_t *data, size_t len) {
    uint8_t hdr[10];
    size_t hdr_len = 0;
    hdr[0] = first_byte;
    if (len < 126U) {
        hdr[1] = (uint8_t)len;
        hdr_len = 2U;
    } else if (len <= 65535U) {
        hdr[1] = 126U;
        hdr[2] = (uint8_t)((len >> 8) & 0xFFU);
        hdr[3] = (uint8_t)(len & 0xFFU);
        hdr_len = 4U;
    } else {
        uint64_t ulen = (uint64_t)len;
        hdr[1] = 127U;
        for (int i = 0; i < 8; i++) {
            hdr[2 + i] = (uint8_t)((ulen >> ((7 - i) * 8)) & 0xFFU);
        }
        hdr_len = 10U;
    }
    assert(runner_socket_send_all(fd, hdr, hdr_len, 5000) == RICO_NET_OK);
    if (len > 0U) {
        assert(runner_socket_send_all(fd, data, len, 5000) == RICO_NET_OK);
    }
}

static void *ws_stream_wire_server_thread(void *arg) {
    mock_server_t *srv = (mock_server_t *)arg;
    struct sockaddr_in client_addr;
    socklen_t addrlen = sizeof(client_addr);
    int client_fd = accept(srv->listen_fd, (struct sockaddr *)&client_addr, &addrlen);
    if (client_fd < 0) return NULL;

    char req_buf[2048] = {0};
    ssize_t n = recv_http_request_headers(client_fd, req_buf, sizeof(req_buf));
    char ws_accept[64] = {0};
    if (n <= 0 || strstr(req_buf, "Upgrade: websocket") == NULL ||
        !extract_ws_accept_from_request(req_buf, ws_accept, sizeof(ws_accept))) {
        close(client_fd);
        return NULL;
    }

    char banner[1600];
    memset(banner, 'A', sizeof(banner));
    banner[sizeof(banner) - 1] = '\0';

    char resp_hdr[2200];
    int rn = snprintf(resp_hdr, sizeof(resp_hdr),
                      "HTTP/1.1 101 Switching Protocols\r\n"
                      "X-Oversized-Proxy-Header: %s\r\n"
                      "sec-websocket-accept:   %s  \r\n\r\n",
                      banner, ws_accept);
    assert(rn > 0 && (size_t)rn < sizeof(resp_hdr));
    assert(runner_socket_send_all(client_fd, (const uint8_t *)resp_hdr, (size_t)rn, 2000) == RICO_NET_OK);

    /* Receive masked Wire v3 frame inside WebSocket binary frame from client */
    uint8_t raw_wire[1024];
    size_t raw_len = 0;
    assert(ws_recv_binary_frame(client_fd, raw_wire, sizeof(raw_wire), &raw_len, 2000) == RICO_NET_OK);
    assert(raw_len == RICO_HEADER_SIZE + 10U + RICO_AEAD_TAG_SIZE);

    frame_header_t rx_hdr;
    assert(frame_header_decode(raw_wire, RICO_HEADER_SIZE, &rx_hdr) == RICO_PROTO_OK);
    assert(rx_hdr.frame_type == FRAME_TASK_ACK);
    assert((rx_hdr.flags & FLAG_ENCRYPTED) != 0);
    assert(rx_hdr.payload_length == 10U);
    assert(memcmp(raw_wire + RICO_HEADER_SIZE, "ws-wire-ok", 10U) == 0);
    for (size_t i = 0; i < RICO_AEAD_TAG_SIZE; i++) {
        assert(raw_wire[RICO_HEADER_SIZE + 10U + i] == 0x55);
    }

    /* Send unsolicited Ping frame, verify client auto-replies with masked Pong, then split Wire v3 reply across 2 WS frames */
    const uint8_t ping_body[4] = {'p', 'i', 'n', 'g'};
    send_unmasked_ws_frame(client_fd, 0x89, ping_body, sizeof(ping_body));

    frame_header_t reply_hdr;
    memset(&reply_hdr, 0, sizeof(reply_hdr));
    reply_hdr.magic = RICO_PROTO_MAGIC;
    reply_hdr.version = RICO_PROTO_VERSION;
    reply_hdr.frame_type = FRAME_EVIDENCE_STREAM;
    reply_hdr.flags = FLAG_ENCRYPTED;
    reply_hdr.stream_id = 7;
    reply_hdr.sequence_number = 42;
    reply_hdr.payload_length = 260U;

    uint8_t wire_reply[RICO_HEADER_SIZE + 260U + RICO_AEAD_TAG_SIZE];
    assert(frame_header_encode(&reply_hdr, wire_reply, RICO_HEADER_SIZE) == RICO_PROTO_OK);
    for (size_t i = 0; i < 260U; i++) {
        wire_reply[RICO_HEADER_SIZE + i] = (uint8_t)((i ^ 0xA5U) & 0xFFU);
    }
    memset(wire_reply + RICO_HEADER_SIZE + 260U, 0x3C, RICO_AEAD_TAG_SIZE);

    size_t split = RICO_HEADER_SIZE + 64U;
    send_unmasked_ws_frame(client_fd, 0x82, wire_reply, split);
    send_unmasked_ws_frame(client_fd, 0x82, wire_reply + split, sizeof(wire_reply) - split);

    /* Read client's auto-reply masked Pong cleanly */
    uint8_t pong_buf[32];
    uint8_t b1_b2[2];
    assert(runner_socket_recv_all(client_fd, b1_b2, 2, 2000) == RICO_NET_OK);
    assert((b1_b2[0] & 0x0FU) == 0x0AU);
    assert((b1_b2[1] & 0x80U) != 0);
    assert((b1_b2[1] & 0x7FU) == 4U);
    uint8_t pmask[4];
    assert(runner_socket_recv_all(client_fd, pmask, 4, 2000) == RICO_NET_OK);
    assert(runner_socket_recv_all(client_fd, pong_buf, 4, 2000) == RICO_NET_OK);
    for (size_t i = 0; i < 4U; i++) pong_buf[i] ^= pmask[i];
    assert(memcmp(pong_buf, ping_body, 4U) == 0);

    srv->auth_succeeded = true;
    close(client_fd);
    return NULL;
}

static void test_websocket_oversized_header_and_streaming_wire_frames(void) {
    printf("  [TEST] Reverse Tunnel: Oversized HTTP header + Zero-Alloc Streaming Wire v3 over WS...\n");
    mock_server_t *srv = (mock_server_t *)calloc(1, sizeof(mock_server_t));
    srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    assert(bind(srv->listen_fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    assert(listen(srv->listen_fd, 5) == 0);
    socklen_t slen = sizeof(sin);
    assert(getsockname(srv->listen_fd, (struct sockaddr *)&sin, &slen) == 0);
    srv->port = ntohs(sin.sin_port);
    assert(pthread_create(&srv->thread, NULL, ws_stream_wire_server_thread, srv) == 0);

    reverse_tunnel_config_t cfg;
    reverse_tunnel_init_config(&cfg);
    cfg.mode = REVERSE_MODE_WEBSOCKET;
    snprintf(cfg.target_host, sizeof(cfg.target_host), "127.0.0.1");
    cfg.target_port = (uint16_t)srv->port;
    cfg.timeout_ms = 2000;

    int fd = reverse_tunnel_dial(&cfg);
    assert(fd >= 0);

    rico_ws_stream_t ws;
    ws_stream_init(&ws, fd, true);

    frame_header_t tx_hdr;
    memset(&tx_hdr, 0, sizeof(tx_hdr));
    tx_hdr.magic = RICO_PROTO_MAGIC;
    tx_hdr.version = RICO_PROTO_VERSION;
    tx_hdr.frame_type = FRAME_TASK_ACK;
    tx_hdr.flags = FLAG_ENCRYPTED;
    tx_hdr.stream_id = 7;
    tx_hdr.sequence_number = 1;
    tx_hdr.payload_length = 10U;

    uint8_t tag[RICO_AEAD_TAG_SIZE];
    memset(tag, 0x55, sizeof(tag));
    assert(ws_stream_send_frame_timeout(&ws, &tx_hdr, (const uint8_t *)"ws-wire-ok", tag, 2000) == RICO_NET_OK);

    uint8_t arena_mem[4096];
    memory_arena_t arena;
    arena_init_static(&arena, arena_mem, sizeof(arena_mem));

    frame_t rx_frame;
    memset(&rx_frame, 0, sizeof(rx_frame));
    assert(ws_stream_recv_frame_arena(&ws, &rx_frame, &arena, 2000) == RICO_NET_OK);
    assert(rx_frame.header.frame_type == FRAME_EVIDENCE_STREAM);
    assert(rx_frame.header.sequence_number == 42U);
    assert(rx_frame.payload_len == 260U);
    for (size_t i = 0; i < 260U; i++) {
        assert(rx_frame.payload[i] == (uint8_t)((i ^ 0xA5U) & 0xFFU));
    }
    for (size_t i = 0; i < RICO_AEAD_TAG_SIZE; i++) {
        assert(rx_frame.tag[i] == 0x3C);
    }

    arena_destroy_and_wipe(&arena);
    close(fd);
    pthread_join(srv->thread, NULL);
    close(srv->listen_fd);
    bool server_verified = srv->auth_succeeded;
    free(srv);
    assert(server_verified == true);
    printf("    -> Oversized header drain + RFC 6455 split-frame Wire v3 stream verified (PASS)\n");
}

static void test_ws_proxy_port_zero_fail_closed(void) {
    printf("  [TEST] Reverse Tunnel: WS mode with proxy_host set & proxy_port=0 fails closed...\n");
    mock_server_t *target_srv = start_mock_server_opts(NULL, false, true, false);

    reverse_tunnel_config_t cfg;
    reverse_tunnel_init_config(&cfg);
    cfg.mode = REVERSE_MODE_WEBSOCKET;
    snprintf(cfg.proxy_host, sizeof(cfg.proxy_host), "127.0.0.1");
    cfg.proxy_port = 0;
    snprintf(cfg.target_host, sizeof(cfg.target_host), "127.0.0.1");
    cfg.target_port = (uint16_t)target_srv->port;
    cfg.timeout_ms = 500;

    assert(reverse_tunnel_dial(&cfg) == RICO_INVALID_SOCKET);

    /* Ensure target mock thread doesn't hang waiting on accept if dial failed closed cleanly */
    int wake_fd = runner_socket_connect("127.0.0.1", (uint16_t)target_srv->port, 500);
    if (wake_fd >= 0) close(wake_fd);
    stop_mock_server(target_srv);
    printf("    -> WS proxy_port=0 rejected fail-closed without proxy bypass (PASS)\n");
}

static void test_ws_recv_binary_frame_control_frames_small_buffer(void) {
    printf("  [TEST] Reverse Tunnel: ws_recv_binary_frame control frames when max_len < control payload...\n");
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    uint8_t ping_payload[20];
    for (size_t i = 0; i < sizeof(ping_payload); i++) {
        ping_payload[i] = (uint8_t)('A' + i);
    }
    send_unmasked_ws_frame(sv[0], 0x89, ping_payload, sizeof(ping_payload));
    const uint8_t close_payload[16] = {0x03, 0xE8, 'b', 'y', 'e', '!', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9'};
    send_unmasked_ws_frame(sv[0], 0x88, close_payload, sizeof(close_payload));

    uint8_t small_buf[8];
    size_t rx_len = 999;
    int rc = ws_recv_binary_frame(sv[1], small_buf, sizeof(small_buf), &rx_len, 1000);
    assert(rc == RICO_NET_ERR_CLOSED);
    assert(rx_len == 0U);

    /* Verify auto-replied masked Pong carried all 20 bytes despite small_buf=8 */
    uint8_t b1_b2[2];
    assert(runner_socket_recv_all(sv[0], b1_b2, 2, 1000) == RICO_NET_OK);
    assert(b1_b2[0] == 0x8A);
    assert(b1_b2[1] == (0x80U | 20U));
    uint8_t mask[4];
    assert(runner_socket_recv_all(sv[0], mask, 4, 1000) == RICO_NET_OK);
    uint8_t pong_body[20];
    assert(runner_socket_recv_all(sv[0], pong_body, 20, 1000) == RICO_NET_OK);
    for (size_t i = 0; i < 20U; i++) pong_body[i] ^= mask[i & 3U];
    assert(memcmp(pong_body, ping_payload, 20U) == 0);

    /* Oversized Ping (>125 bytes per RFC 6455 §5.5) must return RICO_NET_ERR_FRAME_BAD */
    uint8_t bad_ctrl[126];
    memset(bad_ctrl, 'P', sizeof(bad_ctrl));
    send_unmasked_ws_frame(sv[0], 0x89, bad_ctrl, sizeof(bad_ctrl));
    assert(ws_recv_binary_frame(sv[1], small_buf, sizeof(small_buf), &rx_len, 1000) == RICO_NET_ERR_FRAME_BAD);

    close(sv[0]);
    close(sv[1]);
    printf("    -> Small-buffer Ping/Close control handling & RFC 6455 125B limit enforced (PASS)\n");
}

static void test_ws_corrupted_accept_key_and_crlf_headers(void) {
    printf("  [TEST] Reverse Tunnel: Corrupted dynamic Sec-WebSocket-Accept & CRLF injection rejected...\n");
    mock_server_t *srv = start_mock_server_opts(NULL, false, true, true);

    reverse_tunnel_config_t cfg;
    reverse_tunnel_init_config(&cfg);
    cfg.mode = REVERSE_MODE_WEBSOCKET;
    snprintf(cfg.target_host, sizeof(cfg.target_host), "127.0.0.1");
    cfg.target_port = (uint16_t)srv->port;
    cfg.timeout_ms = 1000;
    assert(reverse_tunnel_dial(&cfg) == RICO_INVALID_SOCKET);
    stop_mock_server(srv);

    /* CRLF in ws_path and ws_host must fail closed before connecting */
    mock_server_t *srv_valid = start_mock_server_opts(NULL, false, true, false);
    cfg.target_port = (uint16_t)srv_valid->port;
    snprintf(cfg.ws_path, sizeof(cfg.ws_path), "/wire/v3\r\nX-Inject: 1");
    assert(reverse_tunnel_dial(&cfg) == RICO_INVALID_SOCKET);
    int wake_fd = runner_socket_connect("127.0.0.1", (uint16_t)srv_valid->port, 500);
    if (wake_fd >= 0) close(wake_fd);
    stop_mock_server(srv_valid);
    printf("    -> Corrupted Sec-WebSocket-Accept and CRLF injection rejected fail-closed (PASS)\n");
}

typedef struct {
    int fd;
    const uint8_t *payload;
    size_t total_len;
    bool pong_verified;
} multimb_ws_writer_ctx_t;

static void *multimb_ws_writer_thread(void *arg) {
    multimb_ws_writer_ctx_t *ctx = (multimb_ws_writer_ctx_t *)arg;
    const size_t c1 = 262144U;
    const size_t c2 = 524288U;
    const size_t c3 = ctx->total_len - c1 - c2;

    const uint8_t ping1[12] = {'p', 'i', 'n', 'g', '-', 'o', 'n', 'e', '-', '1', '2', '3'};
    const uint8_t ping2[4] = {'p', 'g', '2', '!'};

    /* Initial binary frame (FIN=0, Opcode=0x02) > 64KB using 64-bit extended header (len==127) */
    send_unmasked_ws_frame(ctx->fd, 0x02, ctx->payload, c1);
    /* Interleaved Ping #1 */
    send_unmasked_ws_frame(ctx->fd, 0x89, ping1, sizeof(ping1));
    /* Continuation fragment #1 (FIN=0, Opcode=0x00) */
    send_unmasked_ws_frame(ctx->fd, 0x00, ctx->payload + c1, c2);
    /* Interleaved empty + 4-byte Ping #2 */
    send_unmasked_ws_frame(ctx->fd, 0x89, NULL, 0U);
    send_unmasked_ws_frame(ctx->fd, 0x89, ping2, sizeof(ping2));
    /* Final continuation fragment (FIN=1, Opcode=0x00) */
    send_unmasked_ws_frame(ctx->fd, 0x80, ctx->payload + c1 + c2, c3);

    /* Verify all 3 client-masked Pong frames arrive intact */
    size_t expected_lens[3] = {12U, 0U, 4U};
    const uint8_t *expected_bodies[3] = {ping1, NULL, ping2};
    for (int p = 0; p < 3; p++) {
        uint8_t b1_b2[2];
        assert(runner_socket_recv_all(ctx->fd, b1_b2, 2, 5000) == RICO_NET_OK);
        assert(b1_b2[0] == 0x8A);
        assert((b1_b2[1] & 0x80U) != 0);
        assert((b1_b2[1] & 0x7FU) == expected_lens[p]);
        uint8_t mask[4];
        assert(runner_socket_recv_all(ctx->fd, mask, 4, 5000) == RICO_NET_OK);
        if (expected_lens[p] > 0U) {
            uint8_t body[16];
            assert(runner_socket_recv_all(ctx->fd, body, expected_lens[p], 5000) == RICO_NET_OK);
            for (size_t i = 0; i < expected_lens[p]; i++) body[i] ^= mask[i & 3U];
            assert(memcmp(body, expected_bodies[p], expected_lens[p]) == 0);
        }
    }
    ctx->pong_verified = true;
    return NULL;
}

static void test_ws_stream_multimb_fragmented_continuation_with_pings(void) {
    printf("  [TEST] Reverse Tunnel: >1.5MiB fragmented WS continuations (0x02/0x00) + interleaved Pings...\n");
    const size_t total_len = 1572864U; /* 1.5 MiB */
    uint8_t *tx_buf = (uint8_t *)malloc(total_len);
    uint8_t *rx_buf = (uint8_t *)calloc(1, total_len);
    assert(tx_buf != NULL && rx_buf != NULL);

    for (size_t i = 0; i < total_len; i++) {
        tx_buf[i] = (uint8_t)((i * 73U + (i >> 8) + 19U) & 0xFFU);
    }

    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    multimb_ws_writer_ctx_t wctx = {sv[0], tx_buf, total_len, false};
    pthread_t th;
    assert(pthread_create(&th, NULL, multimb_ws_writer_thread, &wctx) == 0);

    rico_ws_stream_t ws;
    ws_stream_init(&ws, sv[1], true);
    assert(ws_stream_recv_all(&ws, rx_buf, total_len, 10000) == RICO_NET_OK);

    pthread_join(th, NULL);
    assert(wctx.pong_verified == true);
    assert(memcmp(tx_buf, rx_buf, total_len) == 0);

    free(tx_buf);
    free(rx_buf);
    close(sv[0]);
    close(sv[1]);
    printf("    -> 1.5 MiB fragmented WS 64-bit/continuation stream & Pings verified bit-for-bit (PASS)\n");
}

typedef struct {
    int fd;
    pthread_mutex_t mu;
    bool stop;
} trickle_peer_ctx_t;

static bool trickle_should_stop(trickle_peer_ctx_t *ctx) {
    pthread_mutex_lock(&ctx->mu);
    bool s = ctx->stop;
    pthread_mutex_unlock(&ctx->mu);
    return s;
}

static void *ping_trickle_thread(void *arg) {
    trickle_peer_ctx_t *ctx = (trickle_peer_ctx_t *)arg;
    const uint8_t ping_frame[] = {0x89, 0x02, 'p', 'g'};
    uint8_t drain[64];
    for (int i = 0; i < 40 && !trickle_should_stop(ctx); i++) {
        if (send(ctx->fd, ping_frame, sizeof(ping_frame), MSG_NOSIGNAL) <= 0) break;
        /* Drain any Pong replies so sender never stalls on peer buffer */
        (void)recv(ctx->fd, drain, sizeof(drain), MSG_DONTWAIT);
        rico_hal_sleep_ms(35);
    }
    return NULL;
}

static void *slow_drain_reader_thread(void *arg) {
    trickle_peer_ctx_t *ctx = (trickle_peer_ctx_t *)arg;
    uint8_t sink[4096];
    for (int i = 0; i < 60 && !trickle_should_stop(ctx); i++) {
        rico_hal_sleep_ms(70);
        if (trickle_should_stop(ctx)) break;
        ssize_t n = recv(ctx->fd, sink, sizeof(sink), MSG_DONTWAIT);
        if (n == 0) break;
    }
    return NULL;
}

static void test_ws_deadline_under_slow_ping_drip_and_fragmented_control(void) {
    printf("  [TEST] Reverse Tunnel: Slow Ping drip deadline + RFC 6455 fragmented/oversized control rejection...\n");
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    trickle_peer_ctx_t pctx;
    pctx.fd = sv[0];
    pctx.stop = false;
    assert(pthread_mutex_init(&pctx.mu, NULL) == 0);

    pthread_t th;
    assert(pthread_create(&th, NULL, ping_trickle_thread, &pctx) == 0);

    uint8_t rx_buf[64];
    size_t rx_len = 0;
    uint64_t t0 = rico_hal_get_monotonic_ms();
    int rc = ws_recv_binary_frame(sv[1], rx_buf, sizeof(rx_buf), &rx_len, 200);
    uint64_t elapsed = rico_hal_get_monotonic_ms() - t0;

    pthread_mutex_lock(&pctx.mu);
    pctx.stop = true;
    pthread_mutex_unlock(&pctx.mu);
    close(sv[1]);
    pthread_join(th, NULL);
    close(sv[0]);
    pthread_mutex_destroy(&pctx.mu);

    assert(rc == RICO_NET_ERR_TIMEOUT);
    assert(elapsed >= 150ULL && elapsed < 700ULL);

    /* Fragmented control frames (FIN=0) and >125B Close frames must fail closed with RICO_NET_ERR_FRAME_BAD */
    const uint8_t frag_ping[] = {0x09, 0x02, 'p', 'i'};
    const uint8_t frag_close[] = {0x08, 0x02, 0x03, 0xE8};
    uint8_t oversized_close[130];
    oversized_close[0] = 0x88;
    oversized_close[1] = 126;
    oversized_close[2] = 0x00;
    oversized_close[3] = 126;
    memset(oversized_close + 4, 'C', 126);

    const uint8_t *bad_frames[3] = {frag_ping, frag_close, oversized_close};
    const size_t bad_lens[3] = {sizeof(frag_ping), sizeof(frag_close), sizeof(oversized_close)};
    for (size_t i = 0; i < 3U; i++) {
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        assert(runner_socket_send_all(sv[0], bad_frames[i], bad_lens[i], 1000) == RICO_NET_OK);
        assert(ws_recv_binary_frame(sv[1], rx_buf, sizeof(rx_buf), &rx_len, 500) == RICO_NET_ERR_FRAME_BAD);
        close(sv[0]);
        close(sv[1]);

        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        assert(runner_socket_send_all(sv[0], bad_frames[i], bad_lens[i], 1000) == RICO_NET_OK);
        rico_ws_stream_t ws;
        ws_stream_init(&ws, sv[1], true);
        assert(ws_stream_recv_all(&ws, rx_buf, 4, 500) == RICO_NET_ERR_FRAME_BAD);
        close(sv[0]);
        close(sv[1]);
    }

    /* Orphan proxy password with empty username must fail closed without omitting Proxy-Authorization */
    mock_server_t *srv = start_mock_server("HTTP/1.1 200 Connection established\r\n\r\n", false);
    reverse_tunnel_config_t cfg;
    reverse_tunnel_init_config(&cfg);
    cfg.mode = REVERSE_MODE_HTTP_PROXY;
    snprintf(cfg.proxy_host, sizeof(cfg.proxy_host), "127.0.0.1");
    cfg.proxy_port = (uint16_t)srv->port;
    snprintf(cfg.target_host, sizeof(cfg.target_host), "c2.rric00.internal");
    cfg.target_port = 8443;
    cfg.proxy_auth_user[0] = '\0';
    snprintf(cfg.proxy_auth_pass, sizeof(cfg.proxy_auth_pass), "orphan-secret");
    cfg.timeout_ms = 500;
    assert(reverse_tunnel_dial(&cfg) == RICO_INVALID_SOCKET);
    stop_mock_server(srv);
    printf("    -> Slow Ping drip timed out cleanly in %llu ms; malformed controls & orphan proxy pass rejected (PASS)\n",
           (unsigned long long)elapsed);
}

static void test_ws_multichunk_send_deadline_enforced(void) {
    printf("  [TEST] Reverse Tunnel: Multi-chunk ws_send_binary_frame monotonic deadline under slow peer drain...\n");
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    int small_buf = 4096;
    (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &small_buf, sizeof(small_buf));
    (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &small_buf, sizeof(small_buf));

    trickle_peer_ctx_t pctx;
    pctx.fd = sv[1];
    pctx.stop = false;
    assert(pthread_mutex_init(&pctx.mu, NULL) == 0);

    pthread_t th;
    assert(pthread_create(&th, NULL, slow_drain_reader_thread, &pctx) == 0);

    const size_t payload_len = 262144U; /* 256 KiB = 64 x 4096B chunks */
    uint8_t *big_payload = (uint8_t *)malloc(payload_len);
    assert(big_payload != NULL);
    memset(big_payload, 0x5A, payload_len);

    uint64_t t0 = rico_hal_get_monotonic_ms();
    int rc = ws_send_binary_frame(sv[0], big_payload, payload_len, 180);
    uint64_t elapsed = rico_hal_get_monotonic_ms() - t0;

    pthread_mutex_lock(&pctx.mu);
    pctx.stop = true;
    pthread_mutex_unlock(&pctx.mu);
    close(sv[0]);
    pthread_join(th, NULL);
    close(sv[1]);
    pthread_mutex_destroy(&pctx.mu);
    free(big_payload);

    assert(rc == RICO_NET_ERR_TIMEOUT);
    assert(elapsed >= 130ULL && elapsed < 700ULL);
    printf("    -> 256 KiB slow-drained send aborted cleanly at %llu ms (PASS)\n",
           (unsigned long long)elapsed);
}

int main(void) {
    printf("=================================================================\n");
    printf("  Rric00 Phase 14 Reverse Tunnel & Egress Mesh Unit Suite\n");
    printf("=================================================================\n");

    test_config_defaults();
    test_ws_framing_roundtrip();
    test_ws_control_frames_ping_pong_and_close();
    test_http_connect_proxy_success();
    test_http_connect_proxy_authenticated();
    test_http_connect_proxy_fail_closed_407();
    test_websocket_upgrade_handshake();
    test_proxied_websocket_extended_frame_stream();
    test_websocket_rejects_bad_or_missing_accept();
    test_websocket_oversized_header_and_streaming_wire_frames();
    test_ws_proxy_port_zero_fail_closed();
    test_ws_recv_binary_frame_control_frames_small_buffer();
    test_ws_corrupted_accept_key_and_crlf_headers();
    test_ws_stream_multimb_fragmented_continuation_with_pings();
    test_ws_deadline_under_slow_ping_drip_and_fragmented_control();
    test_ws_multichunk_send_deadline_enforced();

    printf("=================================================================\n");
    printf("  ALL REVERSE TUNNEL AND EGRESS TESTS PASSED (0 ERRORS)\n");
    printf("=================================================================\n");
    return 0;
}
