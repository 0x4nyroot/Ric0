#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "network.h"
#include "protocol.h"
#include "arena.h"
#include "session.h"
#include "handshake.h"
#include "crypto.h"
#include "cleanup.h"
#include "probe_engine.h"
#include "rico_probe.h"

#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <time.h>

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

static int helper_encrypt_frame(uint8_t *ciphertext, uint8_t tag[RICO_AEAD_TAG_SIZE],
                                const uint8_t *plaintext, size_t len,
                                const uint8_t key[RICO_AEAD_KEY_SIZE],
                                const frame_header_t *hdr)
{
    uint8_t aad[RICO_AAD_SIZE];
    if (frame_header_serialize_aad(hdr, aad, sizeof(aad)) != 0) return -1;
    return crypto_aead_encrypt(ciphertext, tag, plaintext, len, key, hdr->nonce, aad, sizeof(aad));
}

static int helper_decrypt_frame(uint8_t *plaintext, const uint8_t *ciphertext, size_t len,
                                const uint8_t tag[RICO_AEAD_TAG_SIZE],
                                const uint8_t key[RICO_AEAD_KEY_SIZE],
                                const frame_header_t *hdr)
{
    uint8_t aad[RICO_AAD_SIZE];
    if (frame_header_serialize_aad(hdr, aad, sizeof(aad)) != 0) return -1;
    return crypto_aead_decrypt(plaintext, ciphertext, len, tag, key, hdr->nonce, aad, sizeof(aad));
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

    rico_socket_t fd = runner_socket_connect("127.0.0.1", 59998, 500);
    assert(fd == RICO_INVALID_SOCKET);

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

static void test_e2e_wire_session_and_evidence_stream(void) {
    printf("  [TEST] End-to-end Wire Protocol v3 session & evidence streaming...\n");

    uint8_t cp_seed[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    uint8_t cp_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t cp_priv[RICO_ED25519_PRIVKEY_SIZE];
    crypto_generate_ed25519_keypair(cp_pub, cp_priv, cp_seed);

    uint16_t port = 0;
    int listen_fd = setup_test_tcp_server(&port);

    pid_t child_pid = fork();
    assert(child_pid >= 0);

    if (child_pid == 0) {
        // İstemci Süreci (Runner)
        close(listen_fd);
        memory_arena_t arena;
        arena_init_dynamic(&arena, RUNNER_DEFAULT_ARENA_SIZE);
        int rc = runner_session_run_client("127.0.0.1", port, 10, cp_pub, 3, &arena);
        arena_destroy_and_wipe(&arena);
        _exit(rc == 0 ? 0 : 1);
    }

    // Sunucu Tarafı (Control Plane Simülasyonu)
    int server_fd = accept(listen_fd, NULL, NULL);
    assert(server_fd >= 0);

    // 1. FRAME_HANDSHAKE_INIT Oku
    frame_header_t init_hdr;
    uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE];
    assert(runner_socket_recv_frame(server_fd, &init_hdr, init_payload, sizeof(init_payload), NULL, 2000) == RICO_NET_OK);
    assert(init_hdr.frame_type == FRAME_HANDSHAKE_INIT);

    // 2. FRAME_HANDSHAKE_RESP Gönder
    uint8_t resp_payload[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    uint8_t server_session_key[RICO_AEAD_KEY_SIZE];
    assert(handshake_server_simulate_response(init_payload, cp_priv, resp_payload, server_session_key) == HANDSHAKE_OK);

    frame_header_t resp_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_HANDSHAKE_RESP,
        .stream_id = init_hdr.stream_id,
        .sequence_number = 1,
        .payload_length = RICO_HANDSHAKE_RESP_PAYLOAD_SIZE
    };
    assert(runner_socket_send_frame(server_fd, &resp_hdr, resp_payload, NULL) == RICO_NET_OK);

    // 3. FRAME_SESSION_ESTABLISHED Oku ve Çöz
    frame_header_t estab_hdr;
    uint8_t enc_estab[RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD];
    uint8_t estab_tag[RICO_AEAD_TAG_SIZE];
    assert(runner_socket_recv_frame(server_fd, &estab_hdr, enc_estab, sizeof(enc_estab), estab_tag, 2000) == RICO_NET_OK);
    assert(estab_hdr.frame_type == FRAME_SESSION_ESTABLISHED);
    assert(estab_hdr.payload_length <= sizeof(enc_estab));

    uint8_t dec_estab[RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD + 1];
    memset(dec_estab, 0, sizeof(dec_estab));
    assert(helper_decrypt_frame(dec_estab, enc_estab, estab_hdr.payload_length,
                                estab_tag, server_session_key, &estab_hdr) == 0);
    assert(memcmp(dec_estab, "RICO_SESSION_OK_V3", 18) == 0);

    // 4. Sunucu -> Runner: Görev Ata (`FRAME_TASK_ASSIGN`)
    time_t now = time(NULL);
    time_t valid_until = now + 900;
    char raw_scope[512];
    int scope_len = snprintf(raw_scope, sizeof(raw_scope),
        "{\"task_id\":\"task-ephemeral\",\"scope_id\":\"scope-net-1\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-net\",\"valid_until\":%lld,\"nonce\":\"nonce-10\"}",
        (long long)valid_until);
    assert(scope_len > 0);

    uint8_t sig[RICO_ED25519_SIG_SIZE];
    crypto_sign_ed25519(sig, cp_priv, (const uint8_t*)raw_scope, (size_t)scope_len);

    char sig_hex[129];
    for (int i = 0; i < 64; i++) {
        snprintf(sig_hex + (i * 2), 3, "%02x", sig[i]);
    }

    char escaped_scope[1024];
    size_t e_idx = 0;
    for (size_t i = 0; i < (size_t)scope_len; i++) {
        if (raw_scope[i] == '"') escaped_scope[e_idx++] = '\\';
        escaped_scope[e_idx++] = raw_scope[i];
    }
    escaped_scope[e_idx] = '\0';

    char task_json[2048];
    int t_len = snprintf(task_json, sizeof(task_json),
        "{\"task_id\":\"task-ephemeral\",\"signature_hex\":\"%s\",\"raw_json\":\"%s\",\"command\":\"echo RICO_VALIDATION_EVIDENCE_SUCCESS\"}",
        sig_hex, escaped_scope);
    assert(t_len > 0);
    size_t task_len = (size_t)t_len;

    uint8_t task_nonce[12];
    construct_rfc8439_nonce(task_nonce, 10, false, 2);
    frame_header_t task_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TASK_ASSIGN,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 10,
        .padding = 0,
        .sequence_number = 2,
        .payload_length = (uint32_t)task_len
    };
    memcpy(task_hdr.nonce, task_nonce, 12);

    uint8_t task_cipher[2048];
    uint8_t task_tag[16];
    assert(helper_encrypt_frame(task_cipher, task_tag, (const uint8_t*)task_json, task_len,
                                server_session_key, &task_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &task_hdr, task_cipher, task_tag) == RICO_NET_OK);

    // 5. Runner'dan FRAME_TASK_ACK Bekle
    frame_header_t task_ack_hdr;
    uint8_t ack_cipher[256];
    uint8_t ack_tag[16];
    assert(runner_socket_recv_frame(server_fd, &task_ack_hdr, ack_cipher, sizeof(ack_cipher), ack_tag, 3000) == RICO_NET_OK);
    assert(task_ack_hdr.frame_type == FRAME_TASK_ACK);

    // 6. Runner'dan FRAME_EVIDENCE_STREAM Bekle ve Doğrula
    frame_header_t ev_hdr;
    uint8_t ev_cipher[2048];
    uint8_t ev_tag[16];
    assert(runner_socket_recv_frame(server_fd, &ev_hdr, ev_cipher, sizeof(ev_cipher), ev_tag, 3000) == RICO_NET_OK);
    assert(ev_hdr.frame_type == FRAME_EVIDENCE_STREAM);
    assert((ev_hdr.flags & FLAG_LAST_CHUNK) != 0);

    uint8_t dec_evidence[2048];
    assert(helper_decrypt_frame(dec_evidence, ev_cipher, ev_hdr.payload_length,
                                ev_tag, server_session_key, &ev_hdr) == 0);
    dec_evidence[ev_hdr.payload_length] = '\0';
    assert(strstr((const char*)dec_evidence, "RICO_VALIDATION_EVIDENCE_SUCCESS") != NULL);
    assert(strstr((const char*)dec_evidence, "\"attestation_public_key\":") != NULL);
    assert(strstr((const char*)dec_evidence, "\"attestation_signature\":") != NULL);
    assert(strstr((const char*)dec_evidence, "\"sha256_checksum\":") != NULL);

    // 6b. Sunucu -> Runner: FRAME_CLEANUP_ORDER Gönder (Şifreli)
    uint8_t cln_order_nonce[12];
    construct_rfc8439_nonce(cln_order_nonce, 10, false, 3);
    frame_header_t cln_order_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_CLEANUP_ORDER,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 10,
        .padding = 0,
        .sequence_number = 3,
        .payload_length = 0
    };
    memcpy(cln_order_hdr.nonce, cln_order_nonce, 12);
    uint8_t cln_order_tag[16] = {0};
    assert(helper_encrypt_frame(NULL, cln_order_tag, NULL, 0, server_session_key, &cln_order_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &cln_order_hdr, NULL, cln_order_tag) == RICO_NET_OK);

    // 6c. Runner -> Sunucu: FRAME_CLEANUP_ACK Al ve Doğrula
    frame_header_t cln_ack_hdr;
    uint8_t cln_ack_cipher[512];
    uint8_t cln_ack_tag[16];
    assert(runner_socket_recv_frame(server_fd, &cln_ack_hdr, cln_ack_cipher, sizeof(cln_ack_cipher), cln_ack_tag, 3000) == RICO_NET_OK);
    assert(cln_ack_hdr.frame_type == FRAME_CLEANUP_ACK);
    assert(cln_ack_hdr.payload_length > 0);

    uint8_t dec_cln_ack[512];
    assert(helper_decrypt_frame(dec_cln_ack, cln_ack_cipher, cln_ack_hdr.payload_length,
                                cln_ack_tag, server_session_key, &cln_ack_hdr) == 0);
    dec_cln_ack[cln_ack_hdr.payload_length] = '\0';
    assert(strstr((const char*)dec_cln_ack, "\"residual_zero\":true") != NULL);
    assert(strstr((const char*)dec_cln_ack, "\"cleanup_success\":true") != NULL);

    // 7. Sunucu -> Runner: FRAME_TERMINATE Gönder (Şifreli)
    uint8_t term_nonce[12];
    construct_rfc8439_nonce(term_nonce, 10, false, 4);
    frame_header_t term_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TERMINATE,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 10,
        .padding = 0,
        .sequence_number = 4,
        .payload_length = 0
    };
    memcpy(term_hdr.nonce, term_nonce, 12);
    uint8_t term_tag[16] = {0};
    assert(helper_encrypt_frame(NULL, term_tag, NULL, 0, server_session_key, &term_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &term_hdr, NULL, term_tag) == RICO_NET_OK);

    // 8. Runner sürecinin temiz çıkış yaptığını doğrula
    int status = 0;
    waitpid(child_pid, &status, 0);
    assert(WIFEXITED(status));
    assert(WEXITSTATUS(status) == 0);

    runner_socket_close(server_fd);
    runner_socket_close(listen_fd);
    printf("    ✓ End-to-end task execution and evidence streaming verified.\n");
}

static void test_e2e_emergency_abort_killswitch(void) {
    printf("  [TEST] End-to-end emergency abort killswitch (FRAME_ABORT_EMERGENCY)...\n");

    uint8_t cp_seed[32] = {9, 8, 7, 6, 5};
    uint8_t cp_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t cp_priv[RICO_ED25519_PRIVKEY_SIZE];
    crypto_generate_ed25519_keypair(cp_pub, cp_priv, cp_seed);

    uint16_t port = 0;
    int listen_fd = setup_test_tcp_server(&port);

    pid_t child_pid = fork();
    assert(child_pid >= 0);

    if (child_pid == 0) {
        close(listen_fd);
        memory_arena_t arena;
        arena_init_dynamic(&arena, RUNNER_DEFAULT_ARENA_SIZE);
        runner_session_run_client("127.0.0.1", port, 20, cp_pub, 5, &arena);
        _exit(0);
    }

    int server_fd = accept(listen_fd, NULL, NULL);
    assert(server_fd >= 0);

    // Handshake
    frame_header_t init_hdr;
    uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE];
    assert(runner_socket_recv_frame(server_fd, &init_hdr, init_payload, sizeof(init_payload), NULL, 2000) == RICO_NET_OK);

    uint8_t resp_payload[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    uint8_t server_session_key[RICO_AEAD_KEY_SIZE];
    assert(handshake_server_simulate_response(init_payload, cp_priv, resp_payload, server_session_key) == HANDSHAKE_OK);

    frame_header_t resp_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_HANDSHAKE_RESP,
        .stream_id = init_hdr.stream_id,
        .sequence_number = 1,
        .payload_length = RICO_HANDSHAKE_RESP_PAYLOAD_SIZE
    };
    assert(runner_socket_send_frame(server_fd, &resp_hdr, resp_payload, NULL) == RICO_NET_OK);

    frame_header_t estab_hdr;
    uint8_t enc_estab[RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD];
    uint8_t estab_tag[RICO_AEAD_TAG_SIZE];
    assert(runner_socket_recv_frame(server_fd, &estab_hdr, enc_estab, sizeof(enc_estab), estab_tag, 2000) == RICO_NET_OK);

    // Sunucu anında şifreli ve kimliği doğrulanmış acil killswitch çerçevesi gönderir
    uint8_t abort_nonce[12];
    construct_rfc8439_nonce(abort_nonce, 20, false, 2);
    frame_header_t abort_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_ABORT_EMERGENCY,
        .flags = FLAG_ENCRYPTED | FLAG_EMERGENCY_ABORT,
        .reserved = 0,
        .stream_id = 20,
        .padding = 0,
        .sequence_number = 2,
        .payload_length = 0
    };
    memcpy(abort_hdr.nonce, abort_nonce, 12);
    uint8_t abort_tag[16] = {0};
    assert(helper_encrypt_frame(NULL, abort_tag, NULL, 0, server_session_key, &abort_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &abort_hdr, NULL, abort_tag) == RICO_NET_OK);

    // Runner derhal exit(0) ile sonlanmalıdır
    int status = 0;
    waitpid(child_pid, &status, 0);
    assert(WIFEXITED(status));
    assert(WEXITSTATUS(status) == 0);

    runner_socket_close(server_fd);
    runner_socket_close(listen_fd);
    printf("    ✓ Immediate emergency abort reap and clean exit strictly verified.\n");
}

static void test_e2e_signed_scope_validation_and_violation(void) {
    printf("  [TEST] End-to-end signed scope token verification & fail-closed rejection...\n");

    uint8_t cp_seed[32] = {0x42, 0x42, 0x42, 0x42, 0x01, 0x02, 0x03, 0x04};
    uint8_t cp_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t cp_priv[RICO_ED25519_PRIVKEY_SIZE];
    crypto_generate_ed25519_keypair(cp_pub, cp_priv, cp_seed);

    uint16_t port = 0;
    int listen_fd = setup_test_tcp_server(&port);

    pid_t child_pid = fork();
    assert(child_pid >= 0);

    if (child_pid == 0) {
        close(listen_fd);
        memory_arena_t arena;
        arena_init_dynamic(&arena, RUNNER_DEFAULT_ARENA_SIZE);
        int rc = runner_session_run_client("127.0.0.1", port, 30, cp_pub, 5, &arena);
        arena_destroy_and_wipe(&arena);
        _exit(rc == 0 ? 0 : 1);
    }

    int server_fd = accept(listen_fd, NULL, NULL);
    assert(server_fd >= 0);

    // 1. Handshake
    frame_header_t init_hdr;
    uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE];
    assert(runner_socket_recv_frame(server_fd, &init_hdr, init_payload, sizeof(init_payload), NULL, 2000) == RICO_NET_OK);

    uint8_t resp_payload[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    uint8_t server_session_key[RICO_AEAD_KEY_SIZE];
    assert(handshake_server_simulate_response(init_payload, cp_priv, resp_payload, server_session_key) == HANDSHAKE_OK);

    frame_header_t resp_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_HANDSHAKE_RESP,
        .stream_id = init_hdr.stream_id,
        .sequence_number = 1,
        .payload_length = RICO_HANDSHAKE_RESP_PAYLOAD_SIZE
    };
    assert(runner_socket_send_frame(server_fd, &resp_hdr, resp_payload, NULL) == RICO_NET_OK);

    frame_header_t estab_hdr;
    uint8_t enc_estab[RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD];
    uint8_t estab_tag[RICO_AEAD_TAG_SIZE];
    assert(runner_socket_recv_frame(server_fd, &estab_hdr, enc_estab, sizeof(enc_estab), estab_tag, 2000) == RICO_NET_OK);

    // 2. PART A: Kapsam İhlali (Tampered Scope Token) Testi
    // Sahte imza ile görev ata
    const char *tampered_json = "{\"task_id\":\"task-violation-01\",\"signature_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\",\"raw_json\":\"{\\\"task_id\\\":\\\"task-violation-01\\\",\\\"scope_id\\\":\\\"sc-0\\\",\\\"target_ip\\\":\\\"127.0.0.1\\\",\\\"plugin_id\\\":\\\"plg\\\",\\\"valid_until\\\":2000000000,\\\"nonce\\\":\\\"1122\\\"}\",\"command\":\"echo MUST_NOT_EXECUTE\"}";
    size_t tampered_len = strlen(tampered_json);

    uint8_t t_nonce[12];
    construct_rfc8439_nonce(t_nonce, 30, false, 2);
    frame_header_t t_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TASK_ASSIGN,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 30,
        .padding = 0,
        .sequence_number = 2,
        .payload_length = (uint32_t)tampered_len
    };
    memcpy(t_hdr.nonce, t_nonce, 12);

    uint8_t t_cipher[1024];
    uint8_t t_tag[16];
    assert(helper_encrypt_frame(t_cipher, t_tag, (const uint8_t*)tampered_json, tampered_len,
                                server_session_key, &t_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &t_hdr, t_cipher, t_tag) == RICO_NET_OK);

    // Runner'dan FRAME_TASK_ACK beklenir (REJECTED & SCOPE_VIOLATION olmalı)
    frame_header_t t_ack_hdr;
    uint8_t t_ack_cipher[512];
    uint8_t t_ack_tag[16];
    assert(runner_socket_recv_frame(server_fd, &t_ack_hdr, t_ack_cipher, sizeof(t_ack_cipher), t_ack_tag, 3000) == RICO_NET_OK);
    assert(t_ack_hdr.frame_type == FRAME_TASK_ACK);

    uint8_t dec_t_ack[512];
    assert(helper_decrypt_frame(dec_t_ack, t_ack_cipher, t_ack_hdr.payload_length,
                                t_ack_tag, server_session_key, &t_ack_hdr) == 0);
    dec_t_ack[t_ack_hdr.payload_length] = '\0';
    assert(strstr((const char*)dec_t_ack, "\"status\":\"REJECTED\"") != NULL);
    assert(strstr((const char*)dec_t_ack, "SCOPE_VIOLATION") != NULL);
    printf("    ✓ Fail-closed scope violation rejected cleanly with FRAME_TASK_ACK.\n");

    // 3. PART B: Geçerli İmzalı Scope Token Testi
    time_t now = time(NULL);
    time_t valid_until = now + 600; // 10 dakika geçerli
    char raw_scope_json[512];
    int r_n = snprintf(raw_scope_json, sizeof(raw_scope_json),
                       "{\"task_id\":\"task-valid-99\",\"scope_id\":\"scope-prod-alpha\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-audit\",\"valid_until\":%lld,\"nonce\":\"crypto-nonce-888\"}",
                       (long long)valid_until);
    assert(r_n > 0);

    uint8_t valid_sig[RICO_ED25519_SIG_SIZE];
    crypto_sign_ed25519(valid_sig, cp_priv, (const uint8_t*)raw_scope_json, (size_t)r_n);

    char valid_sig_hex[129];
    for (int i = 0; i < 64; i++) {
        snprintf(valid_sig_hex + (i * 2), 3, "%02x", valid_sig[i]);
    }

    char escaped_raw[1024];
    size_t e_idx = 0;
    for (size_t i = 0; i < (size_t)r_n; i++) {
        if (raw_scope_json[i] == '"') {
            escaped_raw[e_idx++] = '\\';
        }
        escaped_raw[e_idx++] = raw_scope_json[i];
    }
    escaped_raw[e_idx] = '\0';

    char valid_task_json[2048];
    int v_n = snprintf(valid_task_json, sizeof(valid_task_json),
                      "{\"task_id\":\"task-valid-99\",\"signature_hex\":\"%s\",\"raw_json\":\"%s\",\"command\":\"echo VALID_SCOPE_EXECUTION_SUCCESS\"}",
                      valid_sig_hex, escaped_raw);
    assert(v_n > 0);
    size_t valid_task_len = (size_t)v_n;

    uint8_t v_nonce[12];
    construct_rfc8439_nonce(v_nonce, 30, false, 3);
    frame_header_t v_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TASK_ASSIGN,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 30,
        .padding = 0,
        .sequence_number = 3,
        .payload_length = (uint32_t)valid_task_len
    };
    memcpy(v_hdr.nonce, v_nonce, 12);

    uint8_t v_cipher[2048];
    uint8_t v_tag[16];
    assert(helper_encrypt_frame(v_cipher, v_tag, (const uint8_t*)valid_task_json, valid_task_len,
                                server_session_key, &v_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &v_hdr, v_cipher, v_tag) == RICO_NET_OK);

    // Runner'dan ACCEPTED FRAME_TASK_ACK al
    frame_header_t v_ack_hdr;
    uint8_t v_ack_cipher[512];
    uint8_t v_ack_tag[16];
    assert(runner_socket_recv_frame(server_fd, &v_ack_hdr, v_ack_cipher, sizeof(v_ack_cipher), v_ack_tag, 3000) == RICO_NET_OK);
    assert(v_ack_hdr.frame_type == FRAME_TASK_ACK);

    uint8_t dec_v_ack[512];
    assert(helper_decrypt_frame(dec_v_ack, v_ack_cipher, v_ack_hdr.payload_length,
                                v_ack_tag, server_session_key, &v_ack_hdr) == 0);
    dec_v_ack[v_ack_hdr.payload_length] = '\0';
    assert(strstr((const char*)dec_v_ack, "\"status\":\"ACCEPTED\"") != NULL);

    // Runner'dan FRAME_EVIDENCE_STREAM al ve doğrula
    frame_header_t ev_hdr;
    uint8_t ev_cipher[2048];
    uint8_t ev_tag[16];
    assert(runner_socket_recv_frame(server_fd, &ev_hdr, ev_cipher, sizeof(ev_cipher), ev_tag, 3000) == RICO_NET_OK);
    assert(ev_hdr.frame_type == FRAME_EVIDENCE_STREAM);

    uint8_t dec_ev[2048];
    assert(helper_decrypt_frame(dec_ev, ev_cipher, ev_hdr.payload_length,
                                ev_tag, server_session_key, &ev_hdr) == 0);
    dec_ev[ev_hdr.payload_length] = '\0';
    assert(strstr((const char*)dec_ev, "VALID_SCOPE_EXECUTION_SUCCESS") != NULL);
    assert(strstr((const char*)dec_ev, "task-valid-99") != NULL);

    // Sunucu -> Runner: FRAME_CLEANUP_ORDER Gönder
    uint8_t cln_nonce[12];
    construct_rfc8439_nonce(cln_nonce, 30, false, 4);
    frame_header_t cln_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_CLEANUP_ORDER,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 30,
        .padding = 0,
        .sequence_number = 4,
        .payload_length = 0
    };
    memcpy(cln_hdr.nonce, cln_nonce, 12);
    uint8_t cln_tag[16] = {0};
    assert(helper_encrypt_frame(NULL, cln_tag, NULL, 0, server_session_key, &cln_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &cln_hdr, NULL, cln_tag) == RICO_NET_OK);

    // Runner -> Sunucu: FRAME_CLEANUP_ACK Al
    frame_header_t cln_ack_hdr;
    uint8_t cln_ack_cipher[512];
    uint8_t cln_ack_tag[16];
    assert(runner_socket_recv_frame(server_fd, &cln_ack_hdr, cln_ack_cipher, sizeof(cln_ack_cipher), cln_ack_tag, 3000) == RICO_NET_OK);
    assert(cln_ack_hdr.frame_type == FRAME_CLEANUP_ACK);

    uint8_t dec_cln_ack[512];
    assert(helper_decrypt_frame(dec_cln_ack, cln_ack_cipher, cln_ack_hdr.payload_length,
                                cln_ack_tag, server_session_key, &cln_ack_hdr) == 0);
    dec_cln_ack[cln_ack_hdr.payload_length] = '\0';
    assert(strstr((const char*)dec_cln_ack, "\"residual_zero\":true") != NULL);

    // Sunucu -> Runner: FRAME_TERMINATE
    uint8_t term_nonce[12];
    construct_rfc8439_nonce(term_nonce, 30, false, 5);
    frame_header_t term_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TERMINATE,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 30,
        .padding = 0,
        .sequence_number = 5,
        .payload_length = 0
    };
    memcpy(term_hdr.nonce, term_nonce, 12);
    uint8_t term_tag[16] = {0};
    assert(helper_encrypt_frame(NULL, term_tag, NULL, 0, server_session_key, &term_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &term_hdr, NULL, term_tag) == RICO_NET_OK);

    int status = 0;
    waitpid(child_pid, &status, 0);
    assert(WIFEXITED(status));
    assert(WEXITSTATUS(status) == 0);

    runner_socket_close(server_fd);
    runner_socket_close(listen_fd);
    printf("    ✓ Valid signed scope token verified, evidence collected, cleanup verified.\n");
}

static int net_t1082_execute(rico_probe_ctx_t *ctx) {
    char msg[128] = "NONE";
    rico_probe_param_get_str(ctx->params_json, "msg", msg, sizeof(msg), "NONE");
    char tele[256];
    snprintf(tele, sizeof(tele), "{\"status\":\"SUCCESS\",\"output\":\"%s\"}", msg);
    rico_probe_set_telemetry(ctx, tele);
    rico_probe_add_evidence(ctx, "telemetry", "sysinfo", tele);
    ctx->status_str = RICO_PROBE_STATUS_SUCCESS;
    return RICO_PROBE_OK;
}

static const rico_probe_def_t s_net_t1082_probe = {
    .plugin_id = "plugin-t1082",
    .name = "Native T1082 Sysinfo Probe",
    .technique_id = "T1082",
    .tactic = "discovery",
    .description = "Native C sysinfo discovery probe",
    .version = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege = RICO_PRIVILEGE_UNPRIVILEGED,
    .execute = net_t1082_execute
};

static void test_e2e_plugin_bundle_execution_and_hash_verification(void) {
    printf("  [TEST] End-to-end native probe dispatch, hash binding & execution...\n");

    probe_engine_init();
    probe_engine_register(&s_net_t1082_probe);

    uint8_t cp_seed[32] = {0x55, 0x55, 0x55, 0x55, 0x11, 0x22, 0x33, 0x44};
    uint8_t cp_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t cp_priv[RICO_ED25519_PRIVKEY_SIZE];
    crypto_generate_ed25519_keypair(cp_pub, cp_priv, cp_seed);

    uint16_t port = 0;
    int listen_fd = setup_test_tcp_server(&port);

    pid_t child_pid = fork();
    assert(child_pid >= 0);

    if (child_pid == 0) {
        close(listen_fd);
        memory_arena_t arena;
        arena_init_dynamic(&arena, RUNNER_DEFAULT_ARENA_SIZE);
        int rc = runner_session_run_client("127.0.0.1", port, 40, cp_pub, 5, &arena);
        arena_destroy_and_wipe(&arena);
        _exit(rc == 0 ? 0 : 1);
    }

    int server_fd = accept(listen_fd, NULL, NULL);
    assert(server_fd >= 0);

    // 1. Handshake
    frame_header_t init_hdr;
    uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE];
    assert(runner_socket_recv_frame(server_fd, &init_hdr, init_payload, sizeof(init_payload), NULL, 2000) == RICO_NET_OK);

    uint8_t resp_payload[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    uint8_t server_session_key[RICO_AEAD_KEY_SIZE];
    assert(handshake_server_simulate_response(init_payload, cp_priv, resp_payload, server_session_key) == HANDSHAKE_OK);

    frame_header_t resp_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_HANDSHAKE_RESP,
        .stream_id = init_hdr.stream_id,
        .sequence_number = 1,
        .payload_length = RICO_HANDSHAKE_RESP_PAYLOAD_SIZE
    };
    assert(runner_socket_send_frame(server_fd, &resp_hdr, resp_payload, NULL) == RICO_NET_OK);

    frame_header_t estab_hdr;
    uint8_t enc_estab[RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD];
    uint8_t estab_tag[RICO_AEAD_TAG_SIZE];
    assert(runner_socket_recv_frame(server_fd, &estab_hdr, enc_estab, sizeof(enc_estab), estab_tag, 2000) == RICO_NET_OK);

    const char *expected_bsha = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0";

    // 2. PART A: Bundle SHA-256 Hash Mismatch (Fail-Closed Rejection)
    time_t now = time(NULL);
    time_t valid_until = now + 600;
    char raw_scope_json[512];
    int r_n = snprintf(raw_scope_json, sizeof(raw_scope_json),
                       "{\"task_id\":\"task-bundle-sec\",\"scope_id\":\"scope-prod\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-t1082\",\"valid_until\":%lld,\"nonce\":\"rnd-99\",\"bundle_sha256\":\"%s\"}",
                       (long long)valid_until, expected_bsha);
    assert(r_n > 0);

    uint8_t sig_a[RICO_ED25519_SIG_SIZE];
    crypto_sign_ed25519(sig_a, cp_priv, (const uint8_t*)raw_scope_json, (size_t)r_n);
    char sig_hex_a[129];
    for (int i = 0; i < 64; i++) snprintf(sig_hex_a + (i * 2), 3, "%02x", sig_a[i]);

    char escaped_raw[1024];
    size_t e_idx = 0;
    for (size_t i = 0; i < (size_t)r_n; i++) {
        if (raw_scope_json[i] == '"') escaped_raw[e_idx++] = '\\';
        escaped_raw[e_idx++] = raw_scope_json[i];
    }
    escaped_raw[e_idx] = '\0';

    // Tampered bundle with DIFFERENT hash
    char tampered_bundle_json[2048];
    int tb_n = snprintf(tampered_bundle_json, sizeof(tampered_bundle_json),
                        "{\"task_id\":\"task-bundle-sec\",\"signature_hex\":\"%s\",\"raw_json\":\"%s\",\"bundle_sha256\":\"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\",\"entrypoint\":\"plugin.py\",\"files\":{\"plugin.py\":\"cHJpbnQoJ1RPVEFMTFlfVEFNUEVSRUQnKQo=\"}}",
                        sig_hex_a, escaped_raw);
    assert(tb_n > 0);
    size_t tb_len = (size_t)tb_n;

    uint8_t tb_nonce[12];
    construct_rfc8439_nonce(tb_nonce, 40, false, 2);
    frame_header_t tb_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TASK_ASSIGN,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 40,
        .padding = 0,
        .sequence_number = 2,
        .payload_length = (uint32_t)tb_len
    };
    memcpy(tb_hdr.nonce, tb_nonce, 12);

    uint8_t tb_cipher[2048];
    uint8_t tb_tag[16];
    assert(helper_encrypt_frame(tb_cipher, tb_tag, (const uint8_t*)tampered_bundle_json, tb_len,
                                server_session_key, &tb_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &tb_hdr, tb_cipher, tb_tag) == RICO_NET_OK);

    // Expect REJECTED: BUNDLE_HASH_MISMATCH
    frame_header_t tb_ack_hdr;
    uint8_t tb_ack_cipher[512];
    uint8_t tb_ack_tag[16];
    assert(runner_socket_recv_frame(server_fd, &tb_ack_hdr, tb_ack_cipher, sizeof(tb_ack_cipher), tb_ack_tag, 3000) == RICO_NET_OK);
    assert(tb_ack_hdr.frame_type == FRAME_TASK_ACK);

    uint8_t dec_tb_ack[512];
    assert(helper_decrypt_frame(dec_tb_ack, tb_ack_cipher, tb_ack_hdr.payload_length,
                                tb_ack_tag, server_session_key, &tb_ack_hdr) == 0);
    dec_tb_ack[tb_ack_hdr.payload_length] = '\0';
    assert(strstr((const char*)dec_tb_ack, "\"status\":\"REJECTED\"") != NULL);
    assert(strstr((const char*)dec_tb_ack, "BUNDLE_HASH_MISMATCH") != NULL);
    printf("    ✓ Tampered bundle hash rejected cleanly with BUNDLE_HASH_MISMATCH.\n");

    // 3. PART B: Valid Probe Dispatch with Matching Hash & Structured Parameters
    char valid_bundle_json[4096];
    int vb_n = snprintf(valid_bundle_json, sizeof(valid_bundle_json),
                        "{\"task_id\":\"task-bundle-sec\",\"signature_hex\":\"%s\",\"raw_json\":\"%s\",\"bundle_sha256\":\"%s\",\"plugin_id\":\"plugin-t1082\",\"parameters\":{\"msg\":\"NATIVE_C_PROBE_SUCCESS\"},\"timeout\":10}",
                        sig_hex_a, escaped_raw, expected_bsha);
    assert(vb_n > 0);
    size_t vb_len = (size_t)vb_n;

    uint8_t vb_nonce[12];
    construct_rfc8439_nonce(vb_nonce, 40, false, 3);
    frame_header_t vb_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TASK_ASSIGN,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 40,
        .padding = 0,
        .sequence_number = 3,
        .payload_length = (uint32_t)vb_len
    };
    memcpy(vb_hdr.nonce, vb_nonce, 12);

    uint8_t vb_cipher[4096];
    uint8_t vb_tag[16];
    assert(helper_encrypt_frame(vb_cipher, vb_tag, (const uint8_t*)valid_bundle_json, vb_len,
                                server_session_key, &vb_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &vb_hdr, vb_cipher, vb_tag) == RICO_NET_OK);

    // Expect ACCEPTED ACK
    frame_header_t vb_ack_hdr;
    uint8_t vb_ack_cipher[512];
    uint8_t vb_ack_tag[16];
    assert(runner_socket_recv_frame(server_fd, &vb_ack_hdr, vb_ack_cipher, sizeof(vb_ack_cipher), vb_ack_tag, 3000) == RICO_NET_OK);
    assert(vb_ack_hdr.frame_type == FRAME_TASK_ACK);

    uint8_t dec_vb_ack[512];
    assert(helper_decrypt_frame(dec_vb_ack, vb_ack_cipher, vb_ack_hdr.payload_length,
                                vb_ack_tag, server_session_key, &vb_ack_hdr) == 0);
    dec_vb_ack[vb_ack_hdr.payload_length] = '\0';
    assert(strstr((const char*)dec_vb_ack, "\"status\":\"ACCEPTED\"") != NULL);

    // Expect FRAME_EVIDENCE_STREAM with native C probe output
    frame_header_t ev_hdr;
    uint8_t ev_cipher[4096];
    uint8_t ev_tag[16];
    assert(runner_socket_recv_frame(server_fd, &ev_hdr, ev_cipher, sizeof(ev_cipher), ev_tag, 5000) == RICO_NET_OK);
    assert(ev_hdr.frame_type == FRAME_EVIDENCE_STREAM);

    uint8_t dec_ev[4096];
    assert(helper_decrypt_frame(dec_ev, ev_cipher, ev_hdr.payload_length,
                                ev_tag, server_session_key, &ev_hdr) == 0);
    dec_ev[ev_hdr.payload_length] = '\0';
    assert(strstr((const char*)dec_ev, "NATIVE_C_PROBE_SUCCESS") != NULL);
    printf("    ✓ Native C probe executed with verified bundle hash and streamed evidence successfully.\n");

    // Clean termination
    uint8_t term_nonce[12];
    construct_rfc8439_nonce(term_nonce, 40, false, 4);
    frame_header_t term_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TERMINATE,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 40,
        .padding = 0,
        .sequence_number = 4,
        .payload_length = 0
    };
    memcpy(term_hdr.nonce, term_nonce, 12);
    uint8_t term_tag[16] = {0};
    assert(helper_encrypt_frame(NULL, term_tag, NULL, 0, server_session_key, &term_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &term_hdr, NULL, term_tag) == RICO_NET_OK);

    int status = 0;
    waitpid(child_pid, &status, 0);
    assert(WIFEXITED(status));
    assert(WEXITSTATUS(status) == 0);

    runner_socket_close(server_fd);
    runner_socket_close(listen_fd);
    printf("    ✓ Plugin bundle lifecycle completed cleanly.\n");
}

static void test_e2e_mitm_header_tampering_rejection(void) {
    printf("  [TEST] End-to-end MITM header tampering & fail-closed Poly1305 rejection...\n");

    uint8_t cp_seed[32] = {1, 3, 5, 7, 9, 11};
    uint8_t cp_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t cp_priv[RICO_ED25519_PRIVKEY_SIZE];
    crypto_generate_ed25519_keypair(cp_pub, cp_priv, cp_seed);

    uint16_t port = 0;
    int listen_fd = setup_test_tcp_server(&port);

    pid_t child_pid = fork();
    assert(child_pid >= 0);

    if (child_pid == 0) {
        close(listen_fd);
        memory_arena_t arena;
        arena_init_dynamic(&arena, RUNNER_DEFAULT_ARENA_SIZE);
        runner_session_run_client("127.0.0.1", port, 20, cp_pub, 5, &arena);
        _exit(0);
    }

    int server_fd = accept(listen_fd, NULL, NULL);
    assert(server_fd >= 0);

    // Complete Handshake
    frame_header_t init_hdr;
    uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE];
    assert(runner_socket_recv_frame(server_fd, &init_hdr, init_payload, sizeof(init_payload), NULL, 2000) == RICO_NET_OK);

    uint8_t resp_payload[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    uint8_t server_session_key[RICO_AEAD_KEY_SIZE];
    assert(handshake_server_simulate_response(init_payload, cp_priv, resp_payload, server_session_key) == HANDSHAKE_OK);

    frame_header_t resp_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_HANDSHAKE_RESP,
        .stream_id = init_hdr.stream_id,
        .sequence_number = 1,
        .payload_length = RICO_HANDSHAKE_RESP_PAYLOAD_SIZE
    };
    assert(runner_socket_send_frame(server_fd, &resp_hdr, resp_payload, NULL) == RICO_NET_OK);

    frame_header_t estab_hdr;
    uint8_t enc_estab[RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD];
    uint8_t estab_tag[RICO_AEAD_TAG_SIZE];
    assert(runner_socket_recv_frame(server_fd, &estab_hdr, enc_estab, sizeof(enc_estab), estab_tag, 2000) == RICO_NET_OK);

    // Craft a valid task payload
    const char *task_json = "{\"task_id\":\"task-tamper-mitm\",\"command\":\"echo should_not_run\"}";
    uint8_t task_nonce[12];
    construct_rfc8439_nonce(task_nonce, 10, false, 2);

    frame_header_t task_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TASK_ASSIGN,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 10,
        .padding = 0,
        .sequence_number = 2,
        .payload_length = (uint32_t)strlen(task_json)
    };
    memcpy(task_hdr.nonce, task_nonce, 12);

    uint8_t task_cipher[512];
    uint8_t task_tag[16];
    assert(helper_encrypt_frame(task_cipher, task_tag, (const uint8_t*)task_json, strlen(task_json),
                                server_session_key, &task_hdr) == 0);

    // MITM Attack Simulation: Tamper with stream_id in the wire frame header
    frame_header_t tampered_wire_hdr = task_hdr;
    tampered_wire_hdr.stream_id = 99; // Tampered stream ID!

    // Send tampered frame
    assert(runner_socket_send_frame(server_fd, &tampered_wire_hdr, task_cipher, task_tag) == RICO_NET_OK);

    // Runner must reject frame due to Poly1305 AAD mismatch and must NOT execute or send TASK_ACK
    frame_header_t ack_hdr;
    uint8_t ack_payload[512];
    uint8_t ack_tag[16];
    int recv_rc = runner_socket_recv_frame(server_fd, &ack_hdr, ack_payload, sizeof(ack_payload), ack_tag, 500);
    assert(recv_rc == RICO_NET_ERR_TIMEOUT); // Timed out, runner dropped tampered frame!

    // Now send legitimate FRAME_ABORT_EMERGENCY
    uint8_t abort_nonce[12];
    construct_rfc8439_nonce(abort_nonce, 10, false, 3);
    frame_header_t abort_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_ABORT_EMERGENCY,
        .flags = FLAG_ENCRYPTED | FLAG_EMERGENCY_ABORT,
        .reserved = 0,
        .stream_id = 10,
        .padding = 0,
        .sequence_number = 3,
        .payload_length = 0
    };
    memcpy(abort_hdr.nonce, abort_nonce, 12);
    uint8_t abort_tag[16] = {0};
    assert(helper_encrypt_frame(NULL, abort_tag, NULL, 0, server_session_key, &abort_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &abort_hdr, NULL, abort_tag) == RICO_NET_OK);

    int status = 0;
    waitpid(child_pid, &status, 0);
    assert(WIFEXITED(status));
    assert(WEXITSTATUS(status) == 0);

    runner_socket_close(server_fd);
    runner_socket_close(listen_fd);
    printf("    ✓ MITM tampered frame dropped fail-closed; clean abort verified.\n");
}

int main(void) {
    printf("[RUNNER TEST] Running TCP network socket manager tests...\n");
    test_loopback_frame_roundtrip();
    test_connection_refused();
    test_timeout_and_disconnect();
    test_e2e_wire_session_and_evidence_stream();
    test_e2e_emergency_abort_killswitch();
    test_e2e_signed_scope_validation_and_violation();
    test_e2e_plugin_bundle_execution_and_hash_verification();
    test_e2e_mitm_header_tampering_rejection();
    printf("  ✓ All network and e2e integration tests passed successfully.\n");
    return 0;
}
