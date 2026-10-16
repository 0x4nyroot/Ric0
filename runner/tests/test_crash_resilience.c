#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "network.h"
#include "protocol.h"
#include "arena.h"
#include "cleanup.h"
#include "crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/**
 * Phase 6 Commit 12: TCP Connection Drop and Runner Crash Resilience Tests
 *
 * Verifies that the C Runner gracefully handles network drops, abrupt resets,
 * and abrupt process termination without leaving lingering orphaned resources.
 */

static int create_test_tcp_listener(uint16_t *port_out) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    assert(bind(fd, (struct sockaddr*)&addr, sizeof(addr)) == 0);
    assert(listen(fd, 5) == 0);

    socklen_t len = sizeof(addr);
    assert(getsockname(fd, (struct sockaddr*)&addr, &len) == 0);
    *port_out = ntohs(addr.sin_port);

    return fd;
}

// Scenario A: Sudden TCP drop / disconnect during frame exchange
static void test_tcp_drop_and_timeout_resilience(void) {
    printf("[CHAOS] Scenario A: TCP Sudden Disconnect & Timeout Handling...\n");

    uint16_t port = 0;
    int listen_fd = create_test_tcp_listener(&port);
    assert(port > 0);

    int client_fd = runner_socket_connect("127.0.0.1", port, 1000);
    assert(client_fd >= 0);

    int srv_client_fd = accept(listen_fd, NULL, NULL);
    assert(srv_client_fd >= 0);

    // Abruptly close the server side to simulate sudden network disconnection
    close(srv_client_fd);
    close(listen_fd);

    // Runner attempts to receive frame from dropped socket
    frame_header_t hdr;
    uint8_t payload[512];
    uint8_t tag[16];
    int recv_rc = runner_socket_recv_frame(client_fd, &hdr, payload, sizeof(payload), tag, 500);

    // Must detect connection close or receive error, strictly fail-closed
    assert(recv_rc == RICO_NET_ERR_CLOSED || recv_rc == RICO_NET_ERR_RECV);

    runner_socket_close(client_fd);

    // Verify zero residual state after network drop
    assert(runner_cleanup_verify_residual() == 0);
    assert(runner_cleanup_verify_python_artifacts() == 0);

    printf("  ✓ Scenario A passed: Dropped connection handled cleanly, zero residue.\n");
}

// Scenario B: TCP RST injection during active evidence stream
static void test_tcp_rst_mid_evidence_stream(void) {
    printf("[CHAOS] Scenario B: TCP RST Injection Mid-Evidence Stream...\n");

    uint16_t port = 0;
    int listen_fd = create_test_tcp_listener(&port);
    assert(port > 0);

    int client_fd = runner_socket_connect("127.0.0.1", port, 1000);
    assert(client_fd >= 0);

    int srv_client_fd = accept(listen_fd, NULL, NULL);
    assert(srv_client_fd >= 0);

    // Configure SO_LINGER on server socket with 0 timeout to force hard TCP RST upon close
    struct linger sl;
    sl.l_onoff = 1;
    sl.l_linger = 0;
    setsockopt(srv_client_fd, SOL_SOCKET, SO_LINGER, &sl, sizeof(sl));

    // Server forcibly sends RST by closing with linger 0
    close(srv_client_fd);
    close(listen_fd);

    // Client attempts to send evidence frame
    frame_header_t send_hdr;
    memset(&send_hdr, 0, sizeof(send_hdr));
    send_hdr.magic = RICO_PROTO_MAGIC;
    send_hdr.version = RICO_PROTO_VERSION;
    send_hdr.frame_type = FRAME_EVIDENCE_STREAM;
    send_hdr.flags = 0;
    send_hdr.stream_id = 1;
    send_hdr.sequence_number = 1;
    const char *ev_data = "{\"evidence_type\":\"file_hash\",\"sha256\":\"abcdef123456\"}";
    send_hdr.payload_length = (uint32_t)strlen(ev_data);

    // Ignore SIGPIPE to observe return code
    signal(SIGPIPE, SIG_IGN);

    int send_rc = runner_socket_send_frame(client_fd, &send_hdr, (const uint8_t*)ev_data, NULL);
    assert(send_rc != RICO_NET_OK); // Must fail-closed on RST

    runner_socket_close(client_fd);

    assert(runner_cleanup_verify_residual() == 0);
    printf("  ✓ Scenario B passed: TCP RST properly trapped and rejected.\n");
}

// Scenario C: Runner child process abrupt SIGKILL termination and orphan audit
static void test_runner_sigkill_crash_resilience(void) {
    printf("[CHAOS] Scenario C: Runner Process SIGKILL Crash and Orphan Audit...\n");

    pid_t pid = fork();
    assert(pid >= 0);

    if (pid == 0) {
        // Child: initialize arena and sleep
        memory_arena_t arena;
        arena_init_dynamic(&arena, 32 * 1024);
        runner_register_arena(&arena);
        runner_setup_watchdog(10);

        while (1) {
            usleep(10000);
        }
        exit(0);
    }

    // Parent: send SIGKILL after short delay
    usleep(20000); // 20ms
    int kill_res = kill(pid, SIGKILL);
    assert(kill_res == 0);

    int status = 0;
    pid_t waited = waitpid(pid, &status, 0);
    assert(waited == pid);
    assert(WIFSIGNALED(status));
    assert(WTERMSIG(status) == SIGKILL);

    // Verify system residue is zero
    assert(runner_cleanup_verify_residual() == 0);
    assert(runner_cleanup_verify_python_artifacts() == 0);

    printf("  ✓ Scenario C passed: Abrupt SIGKILL produced zero orphaned processes/files.\n");
}

// Scenario D: Graceful emergency cleanup on SIGTERM
static void test_runner_sigterm_emergency_cleanup(void) {
    printf("[CHAOS] Scenario D: Runner Emergency Cleanup Handler Verification...\n");

    pid_t pid = fork();
    assert(pid >= 0);

    if (pid == 0) {
        memory_arena_t arena;
        arena_init_dynamic(&arena, 16 * 1024);
        runner_register_arena(&arena);

        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = runner_emergency_cleanup;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGTERM, &sa, NULL);

        while (1) {
            pause();
        }
        exit(1);
    }

    usleep(20000);
    assert(kill(pid, SIGTERM) == 0);

    int status = 0;
    waitpid(pid, &status, 0);

    // Emergency cleanup exits with status or terminates
    assert(runner_cleanup_verify_residual() == 0);
    assert(runner_cleanup_verify_python_artifacts() == 0);

    printf("  ✓ Scenario D passed: Emergency signal cleanup verified with zero residual.\n");
}

int main(void) {
    printf("=================================================================\n");
    printf("  Rric00 (Rico) - Phase 6 Commit 12: Network Chaos & Crash Tests \n");
    printf("=================================================================\n");

    test_tcp_drop_and_timeout_resilience();
    test_tcp_rst_mid_evidence_stream();
    test_runner_sigkill_crash_resilience();
    test_runner_sigterm_emergency_cleanup();

    printf("\nAll TCP connection drop and Runner crash resilience tests passed.\n");
    return 0;
}
