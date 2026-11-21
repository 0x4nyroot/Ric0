#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "reverse_tunnel.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* Mock server context */
typedef struct {
    int port;
    int listen_fd;
    pthread_t thread;
    const char *response_headers;
    bool require_auth;
    bool auth_succeeded;
} mock_server_t;

static void *mock_server_thread(void *arg) {
    mock_server_t *srv = (mock_server_t *)arg;
    struct sockaddr_in client_addr;
    socklen_t addrlen = sizeof(client_addr);

    int client_fd = accept(srv->listen_fd, (struct sockaddr *)&client_addr, &addrlen);
    if (client_fd < 0) return NULL;

    char req_buf[2048] = {0};
    ssize_t n = recv(client_fd, req_buf, sizeof(req_buf) - 1, 0);
    if (n > 0) {
        req_buf[n] = '\0';
        if (srv->require_auth) {
            if (strstr(req_buf, "Proxy-Authorization: Basic cmljbzpjMmNyZWQ=") != NULL) {
                srv->auth_succeeded = true;
                const char *ok = "HTTP/1.1 200 Connection established\r\nProxy-Agent: Rric00-Mock\r\n\r\n";
                send(client_fd, ok, strlen(ok), 0);
            } else {
                const char *unauth = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Rric00\"\r\n\r\n";
                send(client_fd, unauth, strlen(unauth), 0);
            }
        } else if (srv->response_headers) {
            send(client_fd, srv->response_headers, strlen(srv->response_headers), 0);
        }
    }

    close(client_fd);
    return NULL;
}

static mock_server_t *start_mock_server(const char *response_headers, bool require_auth) {
    mock_server_t *srv = (mock_server_t *)calloc(1, sizeof(mock_server_t));
    srv->response_headers = response_headers;
    srv->require_auth = require_auth;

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
    ssize_t n = recv(client_fd, req_buf, sizeof(req_buf) - 1, 0);
    if (n > 0 && strstr(req_buf, "CONNECT ") != NULL && strstr(req_buf, "Proxy-Authorization: Basic ") != NULL) {
        const char *ok = "HTTP/1.1 200 Connection established\r\nProxy-Agent: Rric00-SSLBump\r\n\r\n";
        send(client_fd, ok, strlen(ok), 0);

        memset(req_buf, 0, sizeof(req_buf));
        n = recv(client_fd, req_buf, sizeof(req_buf) - 1, 0);
        if (n > 0 && strstr(req_buf, "Upgrade: websocket") != NULL) {
            srv->auth_succeeded = true;
            const char *ws_ok = "HTTP/1.1 101 Switching Protocols\r\n"
                                "Upgrade: websocket\r\n"
                                "Connection: Upgrade\r\n"
                                "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
            send(client_fd, ws_ok, strlen(ws_ok), 0);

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
    const char *resp = "HTTP/1.1 101 Switching Protocols\r\n"
                       "Upgrade: websocket\r\n"
                       "Connection: Upgrade\r\n"
                       "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    mock_server_t *srv = start_mock_server(resp, false);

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
    } else {
        hdr[1] = 126U;
        hdr[2] = (uint8_t)((len >> 8) & 0xFFU);
        hdr[3] = (uint8_t)(len & 0xFFU);
        hdr_len = 4U;
    }
    assert(runner_socket_send_all(fd, hdr, hdr_len, 2000) == RICO_NET_OK);
    if (len > 0U) {
        assert(runner_socket_send_all(fd, data, len, 2000) == RICO_NET_OK);
    }
}

static void *ws_stream_wire_server_thread(void *arg) {
    mock_server_t *srv = (mock_server_t *)arg;
    struct sockaddr_in client_addr;
    socklen_t addrlen = sizeof(client_addr);
    int client_fd = accept(srv->listen_fd, (struct sockaddr *)&client_addr, &addrlen);
    if (client_fd < 0) return NULL;

    char req_buf[2048] = {0};
    ssize_t n = recv(client_fd, req_buf, sizeof(req_buf) - 1, 0);
    if (n <= 0 || strstr(req_buf, "Upgrade: websocket") == NULL) {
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
                      "sec-websocket-accept:   s3pPLMBiTxaQ9kYGzzhZRbK+xOo=  \r\n\r\n",
                      banner);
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

    printf("=================================================================\n");
    printf("  ALL REVERSE TUNNEL AND EGRESS TESTS PASSED (0 ERRORS)\n");
    printf("=================================================================\n");
    return 0;
}
