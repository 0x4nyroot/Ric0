#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "network.h"
#include "protocol.h"
#include "arena.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int setup_test_tcp_server(uint16_t *port_out) {
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_fd >= 0);

    int opt = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0; // Otomatik boştaki port seçimi

    assert(bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr)) == 0);
    assert(listen(listen_fd, 5) == 0);

    socklen_t len = sizeof(addr);
    assert(getsockname(listen_fd, (struct sockaddr*)&addr, &len) == 0);
    *port_out = ntohs(addr.sin_port);

    return listen_fd;
}

static void test_loopback_frame_roundtrip(void) {
    printf("  [TEST] Loopback TCP frame exchange & arena receiver...\n");

    uint16_t port = 0;
    int listen_fd = setup_test_tcp_server(&port);
    assert(port > 0);

    // 1. Client connects via non-blocking runner_socket_connect
    int client_fd = runner_socket_connect("127.0.0.1", port, 2000);
    assert(client_fd >= 0);

    int server_client_fd = accept(listen_fd, NULL, NULL);
    assert(server_client_fd >= 0);

    // 2. Client sends FRAME_TASK_ASSIGN
    frame_header_t send_hdr;
    memset(&send_hdr, 0, sizeof(send_hdr));
    send_hdr.magic = RICO_PROTO_MAGIC;
    send_hdr.version = RICO_PROTO_VERSION;
    send_hdr.frame_type = FRAME_TASK_ASSIGN;
    send_hdr.flags = FLAG_ENCRYPTED;
    send_hdr.stream_id = 7;
    send_hdr.sequence_number = 42;
    const char *task_json = "{\"task_id\":\"probe_audit_01\",\"command\":\"whoami\"}";
    send_hdr.payload_length = (uint32_t)strlen(task_json);
    uint8_t tag[RICO_AEAD_TAG_SIZE] = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
    };

    assert(runner_socket_send_frame(client_fd, &send_hdr, (const uint8_t*)task_json, tag) == RICO_NET_OK);

    // 3. Server receives frame
    frame_header_t recv_hdr;
    uint8_t payload_buf[512];
    uint8_t recv_tag[RICO_AEAD_TAG_SIZE];
    assert(runner_socket_recv_frame(server_client_fd, &recv_hdr, payload_buf, sizeof(payload_buf), recv_tag, 2000) == RICO_NET_OK);

    assert(recv_hdr.frame_type == FRAME_TASK_ASSIGN);
    assert(recv_hdr.stream_id == 7);
    assert(recv_hdr.sequence_number == 42);
    assert(recv_hdr.payload_length == send_hdr.payload_length);
    assert(memcmp(payload_buf, task_json, send_hdr.payload_length) == 0);
    assert(memcmp(recv_tag, tag, RICO_AEAD_TAG_SIZE) == 0);

    // 4. Server sends response back (FRAME_TASK_ACK)
    frame_header_t ack_hdr;
    memset(&ack_hdr, 0, sizeof(ack_hdr));
    ack_hdr.magic = RICO_PROTO_MAGIC;
    ack_hdr.version = RICO_PROTO_VERSION;
    ack_hdr.frame_type = FRAME_TASK_ACK;
    ack_hdr.stream_id = 7;
    ack_hdr.sequence_number = 43;
    const char *ack_payload = "{\"status\":\"ACCEPTED\"}";
    ack_hdr.payload_length = (uint32_t)strlen(ack_payload);

    assert(runner_socket_send_frame(server_client_fd, &ack_hdr, (const uint8_t*)ack_payload, NULL) == RICO_NET_OK);

    // 5. Client receives response via arena-backed receiver
    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 32 * 1024) == true);

    frame_t client_recv_frame;
    assert(runner_socket_recv_frame_arena(client_fd, &client_recv_frame, &arena, 2000) == RICO_NET_OK);

    assert(client_recv_frame.header.frame_type == FRAME_TASK_ACK);
    assert(client_recv_frame.payload_len == ack_hdr.payload_length);
    assert(memcmp(client_recv_frame.payload, ack_payload, ack_hdr.payload_length) == 0);

    arena_destroy_and_wipe(&arena);
    runner_socket_close(client_fd);
    runner_socket_close(server_client_fd);
    runner_socket_close(listen_fd);
    printf("    ✓ Full duplex TCP frame exchange and arena buffer verified.\n");
}

static void test_connection_refused(void) {
    printf("  [TEST] Connection refused handling (non-blocking)...\n");

    // Try connecting to a port where nothing is listening (e.g. 59998)
    int fd = runner_socket_connect("127.0.0.1", 59998, 500);
    assert(fd == RICO_NET_ERR_CONNECT);

    printf("    ✓ Refused connection handled cleanly without hanging.\n");
}

static void test_timeout_and_disconnect(void) {
    printf("  [TEST] Socket timeout and peer disconnect handling...\n");

    uint16_t port = 0;
    int listen_fd = setup_test_tcp_server(&port);

    int client_fd = runner_socket_connect("127.0.0.1", port, 2000);
    assert(client_fd >= 0);
    int server_client_fd = accept(listen_fd, NULL, NULL);
    assert(server_client_fd >= 0);

    // 1. Timeout test: Server sends nothing, client waits with 50ms timeout
    frame_header_t hdr;
    uint8_t buf[64];
    int rc = runner_socket_recv_frame(client_fd, &hdr, buf, sizeof(buf), NULL, 50);
    assert(rc == RICO_NET_ERR_TIMEOUT);

    // 2. Peer disconnect test: Server closes, client recv should detect closed
    close(server_client_fd);
    rc = runner_socket_recv_frame(client_fd, &hdr, buf, sizeof(buf), NULL, 1000);
    assert(rc == RICO_NET_ERR_CLOSED);

    runner_socket_close(client_fd);
    runner_socket_close(listen_fd);
    printf("    ✓ Socket timeout and closed peer gracefully detected.\n");
}

int main(void) {
    printf("[RUNNER TEST] Running TCP network socket manager tests...\n");
    test_loopback_frame_roundtrip();
    test_connection_refused();
    test_timeout_and_disconnect();
    printf("  ✓ All network socket manager tests passed successfully.\n");
    return 0;
}
