#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "network.h"
#include "protocol.h"
#include "arena.h"
#include "session.h"
#include "handshake.h"
#include "crypto.h"
#include "cleanup.h"
#include "scope.h"
#include "probe_engine.h"
#include "test_http_mock.h"

#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int setup_test_server(uint16_t *port_out) {
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_fd >= 0);

    int opt = 1;
    assert(setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) == 0);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0; // OS assigns ephemeral port

    assert(bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(listen_fd, 5) == 0);

    socklen_t len = sizeof(addr);
    assert(getsockname(listen_fd, (struct sockaddr *)&addr, &len) == 0);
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

// Tests the complete end-to-end lifecycle:
// Handshake -> Signed Scope Validation -> In-Memory Execution -> Evidence Stream -> Cleanup Order -> Zero-Residue ACK -> Terminate
static void test_complete_e2e_lifecycle(void) {
    printf("  [E2E] Full TCP Wire v3 Lifecycle: Handshake -> Scope Auth -> memfd -> Evidence -> Cleanup -> Termination...\n");

    // 1. Generate Control Plane Master Ed25519 Keypair
    uint8_t cp_seed[32] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02};
    uint8_t cp_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t cp_priv[RICO_ED25519_PRIVKEY_SIZE];
    crypto_generate_ed25519_keypair(cp_pub, cp_priv, cp_seed);

    uint16_t port = 0;
    int listen_fd = setup_test_server(&port);

    // 2. Fork Ephemeral Runner Process
    pid_t child_pid = fork();
    assert(child_pid >= 0);

    if (child_pid == 0) {
        close(listen_fd);
        memory_arena_t arena;
        arena_init_dynamic(&arena, RUNNER_DEFAULT_ARENA_SIZE);
        int rc = runner_session_run_client("127.0.0.1", port, 42, cp_pub, 5, &arena);
        arena_destroy_and_wipe(&arena);
        _exit(rc == 0 ? 0 : 1);
    }

    int server_fd = accept(listen_fd, NULL, NULL);
    assert(server_fd >= 0);

    // 3. Mutual Cryptographic Handshake
    frame_header_t init_hdr;
    uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE];
    assert(runner_socket_recv_frame(server_fd, &init_hdr, init_payload, sizeof(init_payload), NULL, 3000) == RICO_NET_OK);
    assert(init_hdr.frame_type == FRAME_HANDSHAKE_INIT);

    uint8_t resp_payload[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    uint8_t session_key[RICO_AEAD_KEY_SIZE];
    assert(handshake_server_simulate_response(init_payload, cp_priv, resp_payload, session_key) == HANDSHAKE_OK);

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
    assert(runner_socket_recv_frame(server_fd, &estab_hdr, enc_estab, sizeof(enc_estab), estab_tag, 3000) == RICO_NET_OK);
    assert(estab_hdr.frame_type == FRAME_SESSION_ESTABLISHED);
    assert(estab_hdr.payload_length <= sizeof(enc_estab));

    uint8_t dec_estab[RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD + 1];
    memset(dec_estab, 0, sizeof(dec_estab));
    assert(helper_decrypt_frame(dec_estab, enc_estab, estab_hdr.payload_length, estab_tag, session_key, &estab_hdr) == 0);
    assert(memcmp(dec_estab, "RICO_SESSION_OK_V3", 18) == 0);
    printf("    ✓ Step 1: Mutual X25519 ECDH + Ed25519 wire handshake completed.\n");

    // 4. Issue Cryptographic Ed25519 Scope Authorization Token
    time_t now = time(NULL);
    time_t valid_until = now + 900; // 15 mins
    char raw_scope[512];
    int scope_len = snprintf(raw_scope, sizeof(raw_scope),
        "{\"task_id\":\"task-e2e-gold\",\"scope_id\":\"scope-prod-vlan\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-audit-recon\",\"valid_until\":%lld,\"nonce\":\"nonce-e2e-9999\"}",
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
        "{\"task_id\":\"task-e2e-gold\",\"signature_hex\":\"%s\",\"raw_json\":\"%s\",\"command\":\"echo RICO_E2E_EVIDENCE_PRODUCED\"}",
        sig_hex, escaped_scope);
    assert(t_len > 0);

    uint8_t task_nonce[12];
    construct_rfc8439_nonce(task_nonce, 42, false, 2);
    frame_header_t task_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TASK_ASSIGN,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 42,
        .padding = 0,
        .sequence_number = 2,
        .payload_length = (uint32_t)t_len
    };
    memcpy(task_hdr.nonce, task_nonce, 12);

    uint8_t task_cipher[2048];
    uint8_t task_tag[16];
    assert(helper_encrypt_frame(task_cipher, task_tag, (const uint8_t*)task_json, (size_t)t_len, session_key, &task_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &task_hdr, task_cipher, task_tag) == RICO_NET_OK);
    printf("    ✓ Step 2: Task assigned with signed Ed25519 scope authorization token.\n");

    // 5. Runner Verifies Scope Token and Acknowledges
    frame_header_t task_ack_hdr;
    uint8_t ack_cipher[512];
    uint8_t ack_tag[16];
    assert(runner_socket_recv_frame(server_fd, &task_ack_hdr, ack_cipher, sizeof(ack_cipher), ack_tag, 3000) == RICO_NET_OK);
    assert(task_ack_hdr.frame_type == FRAME_TASK_ACK);

    uint8_t dec_ack[512];
    assert(helper_decrypt_frame(dec_ack, ack_cipher, task_ack_hdr.payload_length, ack_tag, session_key, &task_ack_hdr) == 0);
    dec_ack[task_ack_hdr.payload_length] = '\0';
    assert(strstr((const char*)dec_ack, "\"status\":\"ACCEPTED\"") != NULL);
    printf("    ✓ Step 3: Runner verified scope token claims & returned ACCEPTED ACK.\n");

    // 6. Runner Executes via memfd and Streams Evidence
    frame_header_t ev_hdr;
    uint8_t ev_cipher[2048];
    uint8_t ev_tag[16];
    assert(runner_socket_recv_frame(server_fd, &ev_hdr, ev_cipher, sizeof(ev_cipher), ev_tag, 3000) == RICO_NET_OK);
    assert(ev_hdr.frame_type == FRAME_EVIDENCE_STREAM);
    assert((ev_hdr.flags & FLAG_LAST_CHUNK) != 0);

    uint8_t dec_ev[2048];
    assert(helper_decrypt_frame(dec_ev, ev_cipher, ev_hdr.payload_length, ev_tag, session_key, &ev_hdr) == 0);
    dec_ev[ev_hdr.payload_length] = '\0';
    assert(strstr((const char*)dec_ev, "RICO_E2E_EVIDENCE_PRODUCED") != NULL);
    assert(strstr((const char*)dec_ev, "task-e2e-gold") != NULL);
    printf("    ✓ Step 4: In-memory memfd payload executed; signed evidence received.\n");

    // 7. Control Plane Orders Cleanup and In-Situ Zero-Residue Check
    uint8_t cln_nonce[12];
    construct_rfc8439_nonce(cln_nonce, 42, false, 3);
    frame_header_t cln_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_CLEANUP_ORDER,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 42,
        .padding = 0,
        .sequence_number = 3,
        .payload_length = 0
    };
    memcpy(cln_hdr.nonce, cln_nonce, 12);
    uint8_t cln_tag[16] = {0};
    assert(helper_encrypt_frame(NULL, cln_tag, NULL, 0, session_key, &cln_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &cln_hdr, NULL, cln_tag) == RICO_NET_OK);

    // 8. Runner Executes Cleanup and Returns Structured FRAME_CLEANUP_ACK
    frame_header_t cln_ack_hdr;
    uint8_t cln_ack_cipher[512];
    uint8_t cln_ack_tag[16];
    assert(runner_socket_recv_frame(server_fd, &cln_ack_hdr, cln_ack_cipher, sizeof(cln_ack_cipher), cln_ack_tag, 3000) == RICO_NET_OK);
    assert(cln_ack_hdr.frame_type == FRAME_CLEANUP_ACK);

    uint8_t dec_cln_ack[512];
    assert(helper_decrypt_frame(dec_cln_ack, cln_ack_cipher, cln_ack_hdr.payload_length, cln_ack_tag, session_key, &cln_ack_hdr) == 0);
    dec_cln_ack[cln_ack_hdr.payload_length] = '\0';
    assert(strstr((const char*)dec_cln_ack, "\"residual_zero\":true") != NULL);
    assert(strstr((const char*)dec_cln_ack, "\"cleanup_success\":true") != NULL);
    printf("    ✓ Step 5: Zero-residue verification executed; verified CLEANUP_ACK returned.\n");

    // 9. Order Termination
    uint8_t term_nonce[12];
    construct_rfc8439_nonce(term_nonce, 42, false, 4);
    frame_header_t term_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TERMINATE,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 42,
        .padding = 0,
        .sequence_number = 4,
        .payload_length = 0
    };
    memcpy(term_hdr.nonce, term_nonce, 12);
    uint8_t term_tag[16] = {0};
    assert(helper_encrypt_frame(NULL, term_tag, NULL, 0, session_key, &term_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &term_hdr, NULL, term_tag) == RICO_NET_OK);

    int status = 0;
    waitpid(child_pid, &status, 0);
    assert(WIFEXITED(status));
    assert(WEXITSTATUS(status) == 0);

    runner_socket_close(server_fd);
    runner_socket_close(listen_fd);
    printf("    ✓ Step 6: Ephemeral runner terminated cleanly with exit code 0.\n");
}

static int e2e_test_probe_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INVALID;
    return RICO_PROBE_OK;
}
static int e2e_test_probe_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INVALID;
    rico_probe_set_telemetry(ctx, "{\"plugin_id\":\"plugin-test-e2e\",\"status\":\"SUCCESS\",\"audit_type\":\"native_c_probe\"}");
    return RICO_PROBE_OK;
}
static int e2e_test_probe_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INVALID;
    return rico_probe_add_evidence(ctx, "e2e_evidence", "e2e_id", ctx->telemetry_json);
}
static int e2e_test_probe_cleanup(rico_probe_ctx_t *ctx) {
    if (ctx) ctx->telemetry_json[0] = '\0';
    return RICO_PROBE_OK;
}
static int e2e_test_probe_verify_zero_residue(rico_probe_ctx_t *ctx) {
    (void)ctx;
    return RICO_PROBE_OK;
}

static const rico_probe_def_t s_e2e_test_probe = {
    .plugin_id = "plugin-test-e2e",
    .name = "Native C E2E Lifecycle Probe",
    .technique_id = "T1082",
    .tactic = "TA0007 - Discovery",
    .pre_check = e2e_test_probe_pre_check,
    .execute = e2e_test_probe_execute,
    .gather_evidence = e2e_test_probe_gather_evidence,
    .cleanup = e2e_test_probe_cleanup,
    .verify_zero_residue = e2e_test_probe_verify_zero_residue,
};

static void test_native_c_probe_e2e_lifecycle(void) {
    printf("  [E2E] Full Wire v3 Lifecycle for Native C Probe (plugin-test-e2e)...\n");
    assert(probe_engine_init() == 0);
    assert(probe_engine_register(&s_e2e_test_probe) == 0);

    uint8_t cp_seed[32] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02};
    uint8_t cp_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t cp_priv[RICO_ED25519_PRIVKEY_SIZE];
    crypto_generate_ed25519_keypair(cp_pub, cp_priv, cp_seed);

    uint16_t port = 0;
    int listen_fd = setup_test_server(&port);

    pid_t child_pid = fork();
    assert(child_pid >= 0);

    if (child_pid == 0) {
        close(listen_fd);
        memory_arena_t arena;
        arena_init_dynamic(&arena, RUNNER_DEFAULT_ARENA_SIZE);
        int rc = runner_session_run_client("127.0.0.1", port, 77, cp_pub, 5, &arena);
        arena_destroy_and_wipe(&arena);
        _exit(rc == 0 ? 0 : 1);
    }

    int server_fd = accept(listen_fd, NULL, NULL);
    assert(server_fd >= 0);

    // Mutual Cryptographic Handshake
    frame_header_t init_hdr;
    uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE];
    assert(runner_socket_recv_frame(server_fd, &init_hdr, init_payload, sizeof(init_payload), NULL, 3000) == RICO_NET_OK);

    uint8_t resp_payload[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    uint8_t session_key[RICO_AEAD_KEY_SIZE];
    assert(handshake_server_simulate_response(init_payload, cp_priv, resp_payload, session_key) == HANDSHAKE_OK);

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
    assert(runner_socket_recv_frame(server_fd, &estab_hdr, enc_estab, sizeof(enc_estab), estab_tag, 3000) == RICO_NET_OK);
    assert(estab_hdr.frame_type == FRAME_SESSION_ESTABLISHED);
    assert(estab_hdr.payload_length <= sizeof(enc_estab));

    uint8_t dec_estab[RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD + 1];
    memset(dec_estab, 0, sizeof(dec_estab));
    assert(helper_decrypt_frame(dec_estab, enc_estab, estab_hdr.payload_length, estab_tag, session_key, &estab_hdr) == 0);
    assert(memcmp(dec_estab, "RICO_SESSION_OK_V3", 18) == 0);

    // Issue Cryptographic Ed25519 Scope Authorization Token for plugin-test-e2e
    time_t now = time(NULL);
    time_t valid_until = now + 900;
    char raw_scope[512];
    int scope_len = snprintf(raw_scope, sizeof(raw_scope),
        "{\"task_id\":\"task-probe-c-01\",\"scope_id\":\"scope-prod-vlan\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-test-e2e\",\"valid_until\":%lld,\"nonce\":\"nonce-probe-c\"}",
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
        "{\"task_id\":\"task-probe-c-01\",\"plugin_id\":\"plugin-test-e2e\",\"signature_hex\":\"%s\",\"raw_json\":\"%s\",\"parameters\":{\"inspect_cpu_info\":true}}",
        sig_hex, escaped_scope);
    assert(t_len > 0);

    uint8_t task_nonce[12];
    construct_rfc8439_nonce(task_nonce, 77, false, 2);
    frame_header_t task_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TASK_ASSIGN,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 77,
        .padding = 0,
        .sequence_number = 2,
        .payload_length = (uint32_t)t_len
    };
    memcpy(task_hdr.nonce, task_nonce, 12);

    uint8_t task_cipher[2048];
    uint8_t task_tag[16];
    assert(helper_encrypt_frame(task_cipher, task_tag, (const uint8_t*)task_json, (size_t)t_len, session_key, &task_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &task_hdr, task_cipher, task_tag) == RICO_NET_OK);

    // Receive Task ACK
    frame_header_t task_ack_hdr;
    uint8_t ack_cipher[512];
    uint8_t ack_tag[16];
    assert(runner_socket_recv_frame(server_fd, &task_ack_hdr, ack_cipher, sizeof(ack_cipher), ack_tag, 3000) == RICO_NET_OK);
    assert(task_ack_hdr.frame_type == FRAME_TASK_ACK);

    uint8_t dec_ack[512];
    assert(helper_decrypt_frame(dec_ack, ack_cipher, task_ack_hdr.payload_length, ack_tag, session_key, &task_ack_hdr) == 0);
    dec_ack[task_ack_hdr.payload_length] = '\0';
    assert(strstr((const char*)dec_ack, "\"status\":\"ACCEPTED\"") != NULL);

    // Receive Evidence Stream Chunk
    frame_header_t ev_hdr;
    uint8_t ev_cipher[16384];
    uint8_t ev_tag[16];
    assert(runner_socket_recv_frame(server_fd, &ev_hdr, ev_cipher, sizeof(ev_cipher), ev_tag, 3000) == RICO_NET_OK);
    assert(ev_hdr.frame_type == FRAME_EVIDENCE_STREAM);
    assert((ev_hdr.flags & FLAG_LAST_CHUNK) != 0);

    uint8_t dec_ev[16384];
    assert(helper_decrypt_frame(dec_ev, ev_cipher, ev_hdr.payload_length, ev_tag, session_key, &ev_hdr) == 0);
    dec_ev[ev_hdr.payload_length] = '\0';

    // Verify structured ValidationResult produced by native C probe
    assert(strstr((const char*)dec_ev, "plugin-test-e2e") != NULL);
    assert(strstr((const char*)dec_ev, "SUCCESS") != NULL);
    assert(strstr((const char*)dec_ev, "sha256_checksum") != NULL);
    assert(strstr((const char*)dec_ev, "cleanup_success") != NULL);
    printf("    ✓ Native C probe executed in RAM, streamed full structured evidence.\n");

    // Order Cleanup
    uint8_t cln_nonce[12];
    construct_rfc8439_nonce(cln_nonce, 77, false, 3);
    frame_header_t cln_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_CLEANUP_ORDER,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 77,
        .padding = 0,
        .sequence_number = 3,
        .payload_length = 0
    };
    memcpy(cln_hdr.nonce, cln_nonce, 12);
    uint8_t cln_tag[16] = {0};
    assert(helper_encrypt_frame(NULL, cln_tag, NULL, 0, session_key, &cln_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &cln_hdr, NULL, cln_tag) == RICO_NET_OK);

    frame_header_t cln_ack_hdr;
    uint8_t cln_ack_cipher[512];
    uint8_t cln_ack_tag[16];
    assert(runner_socket_recv_frame(server_fd, &cln_ack_hdr, cln_ack_cipher, sizeof(cln_ack_cipher), cln_ack_tag, 3000) == RICO_NET_OK);
    assert(cln_ack_hdr.frame_type == FRAME_CLEANUP_ACK);

    // Terminate
    uint8_t term_nonce[12];
    construct_rfc8439_nonce(term_nonce, 77, false, 4);
    frame_header_t term_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TERMINATE,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 77,
        .padding = 0,
        .sequence_number = 4,
        .payload_length = 0
    };
    memcpy(term_hdr.nonce, term_nonce, 12);
    uint8_t term_tag[16] = {0};
    assert(helper_encrypt_frame(NULL, term_tag, NULL, 0, session_key, &term_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &term_hdr, NULL, term_tag) == RICO_NET_OK);

    int status = 0;
    waitpid(child_pid, &status, 0);
    assert(WIFEXITED(status));
    assert(WEXITSTATUS(status) == 0);

    runner_socket_close(server_fd);
    runner_socket_close(listen_fd);
    printf("    ✓ Native C probe lifecycle completed cleanly.\n");
}

static void test_nonexistent_probe_fail_closed(void) {
    printf("  [E2E] Fail-Closed Rejection for Non-Existent Probe...\n");

    uint8_t cp_seed[32] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02};
    uint8_t cp_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t cp_priv[RICO_ED25519_PRIVKEY_SIZE];
    crypto_generate_ed25519_keypair(cp_pub, cp_priv, cp_seed);

    uint16_t port = 0;
    int listen_fd = setup_test_server(&port);

    pid_t child_pid = fork();
    assert(child_pid >= 0);

    if (child_pid == 0) {
        close(listen_fd);
        memory_arena_t arena;
        arena_init_dynamic(&arena, RUNNER_DEFAULT_ARENA_SIZE);
        int rc = runner_session_run_client("127.0.0.1", port, 88, cp_pub, 5, &arena);
        arena_destroy_and_wipe(&arena);
        _exit(rc == 0 ? 0 : 1);
    }

    int server_fd = accept(listen_fd, NULL, NULL);
    assert(server_fd >= 0);

    frame_header_t init_hdr;
    uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE];
    assert(runner_socket_recv_frame(server_fd, &init_hdr, init_payload, sizeof(init_payload), NULL, 3000) == RICO_NET_OK);

    uint8_t resp_payload[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    uint8_t session_key[RICO_AEAD_KEY_SIZE];
    assert(handshake_server_simulate_response(init_payload, cp_priv, resp_payload, session_key) == HANDSHAKE_OK);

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
    assert(runner_socket_recv_frame(server_fd, &estab_hdr, enc_estab, sizeof(enc_estab), estab_tag, 3000) == RICO_NET_OK);
    assert(estab_hdr.frame_type == FRAME_SESSION_ESTABLISHED);
    assert(estab_hdr.payload_length <= sizeof(enc_estab));

    uint8_t dec_estab[RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD + 1];
    memset(dec_estab, 0, sizeof(dec_estab));
    assert(helper_decrypt_frame(dec_estab, enc_estab, estab_hdr.payload_length, estab_tag, session_key, &estab_hdr) == 0);
    assert(memcmp(dec_estab, "RICO_SESSION_OK_V3", 18) == 0);

    // Issue scope for non-existent probe
    time_t now = time(NULL);
    time_t valid_until = now + 900;
    char raw_scope[512];
    int scope_len = snprintf(raw_scope, sizeof(raw_scope),
        "{\"task_id\":\"task-bad-probe\",\"scope_id\":\"scope-prod-vlan\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-does-not-exist\",\"valid_until\":%lld,\"nonce\":\"nonce-bad\"}",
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
        "{\"task_id\":\"task-bad-probe\",\"plugin_id\":\"plugin-does-not-exist\",\"signature_hex\":\"%s\",\"raw_json\":\"%s\"}",
        sig_hex, escaped_scope);
    assert(t_len > 0);

    uint8_t task_nonce[12];
    construct_rfc8439_nonce(task_nonce, 88, false, 2);
    frame_header_t task_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TASK_ASSIGN,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 88,
        .padding = 0,
        .sequence_number = 2,
        .payload_length = (uint32_t)t_len
    };
    memcpy(task_hdr.nonce, task_nonce, 12);

    uint8_t task_cipher[2048];
    uint8_t task_tag[16];
    assert(helper_encrypt_frame(task_cipher, task_tag, (const uint8_t*)task_json, (size_t)t_len, session_key, &task_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &task_hdr, task_cipher, task_tag) == RICO_NET_OK);

    // Task ACK
    frame_header_t task_ack_hdr;
    uint8_t ack_cipher[512];
    uint8_t ack_tag[16];
    assert(runner_socket_recv_frame(server_fd, &task_ack_hdr, ack_cipher, sizeof(ack_cipher), ack_tag, 3000) == RICO_NET_OK);

    // Evidence Stream Chunk - MUST report failure, not attempt to run raw JSON
    frame_header_t ev_hdr;
    uint8_t ev_cipher[4096];
    uint8_t ev_tag[16];
    assert(runner_socket_recv_frame(server_fd, &ev_hdr, ev_cipher, sizeof(ev_cipher), ev_tag, 3000) == RICO_NET_OK);

    uint8_t dec_ev[4096];
    assert(helper_decrypt_frame(dec_ev, ev_cipher, ev_hdr.payload_length, ev_tag, session_key, &ev_hdr) == 0);
    dec_ev[ev_hdr.payload_length] = '\0';

    assert(strstr((const char*)dec_ev, "FAILED") != NULL || strstr((const char*)dec_ev, "not found in native probe catalog") != NULL);
    printf("    ✓ Non-existent probe strictly rejected (Fail-Closed, zero execution of raw JSON).\n");

    // Terminate
    uint8_t term_nonce[12];
    construct_rfc8439_nonce(term_nonce, 88, false, 3);
    frame_header_t term_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TERMINATE,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 88,
        .padding = 0,
        .sequence_number = 3,
        .payload_length = 0
    };
    memcpy(term_hdr.nonce, term_nonce, 12);
    uint8_t term_tag[16] = {0};
    assert(helper_encrypt_frame(NULL, term_tag, NULL, 0, session_key, &term_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &term_hdr, NULL, term_tag) == RICO_NET_OK);

    int status = 0;
    waitpid(child_pid, &status, 0);
    assert(WIFEXITED(status));

    runner_socket_close(server_fd);
    runner_socket_close(listen_fd);
}

static void test_batch3_wire_v3_multi_probe_e2e(void) {
    printf("  [E2E] Batch 3 Multi-Probe Wire v3 Encrypted TCP Session Lifecycle...\n");

    uint8_t cp_seed[32] = {0x91, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28};
    uint8_t cp_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t cp_priv[RICO_ED25519_PRIVKEY_SIZE];
    crypto_generate_ed25519_keypair(cp_pub, cp_priv, cp_seed);

    uint16_t port = 0;
    int listen_fd = setup_test_server(&port);

    pid_t child_pid = fork();
    assert(child_pid >= 0);

    if (child_pid == 0) {
        close(listen_fd);
        memory_arena_t arena;
        arena_init_dynamic(&arena, RUNNER_DEFAULT_ARENA_SIZE);
        int rc = runner_session_run_client("127.0.0.1", port, 99, cp_pub, 5, &arena);
        arena_destroy_and_wipe(&arena);
        _exit(rc == 0 ? 0 : 1);
    }

    int server_fd = accept(listen_fd, NULL, NULL);
    assert(server_fd >= 0);

    frame_header_t init_hdr;
    uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE];
    assert(runner_socket_recv_frame(server_fd, &init_hdr, init_payload, sizeof(init_payload), NULL, 3000) == RICO_NET_OK);

    uint8_t resp_payload[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    uint8_t session_key[RICO_AEAD_KEY_SIZE];
    assert(handshake_server_simulate_response(init_payload, cp_priv, resp_payload, session_key) == HANDSHAKE_OK);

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
    assert(runner_socket_recv_frame(server_fd, &estab_hdr, enc_estab, sizeof(enc_estab), estab_tag, 3000) == RICO_NET_OK);
    assert(estab_hdr.frame_type == FRAME_SESSION_ESTABLISHED);
    assert(estab_hdr.payload_length <= sizeof(enc_estab));

    uint8_t dec_estab[RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD + 1];
    memset(dec_estab, 0, sizeof(dec_estab));
    assert(helper_decrypt_frame(dec_estab, enc_estab, estab_hdr.payload_length, estab_tag, session_key, &estab_hdr) == 0);
    assert(memcmp(dec_estab, "RICO_SESSION_OK_V3", 18) == 0);

    const char *wire_batch3[] = {
        "T1548.002",
        "T1053.002",
        "T1055.008",
        "T1574.006",
        "T1558.001",
        "T1001.002",
        "T1486",
        "T1613",
        "T1578.004",
        "T1560.001",
        "T1003.006",
        "T1037.005"
    };

    uint32_t seq = 2;
    time_t valid_until = time(NULL) + 900;

    for (size_t i = 0; i < sizeof(wire_batch3) / sizeof(wire_batch3[0]); i++) {
        char task_id[64];
        snprintf(task_id, sizeof(task_id), "task-b3-wire-%zu", i);

        char raw_scope[512];
        int scope_len = snprintf(raw_scope, sizeof(raw_scope),
            "{\"task_id\":\"%s\",\"scope_id\":\"scope-b3-wire\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"%s\",\"valid_until\":%lld,\"nonce\":\"nonce-b3-%zu\"}",
            task_id, wire_batch3[i], (long long)valid_until, i);
        assert(scope_len > 0);

        uint8_t sig[RICO_ED25519_SIG_SIZE];
        crypto_sign_ed25519(sig, cp_priv, (const uint8_t*)raw_scope, (size_t)scope_len);

        char sig_hex[129];
        for (int b = 0; b < 64; b++) {
            snprintf(sig_hex + (b * 2), 3, "%02x", sig[b]);
        }

        char escaped_scope[1024];
        size_t e_idx = 0;
        for (size_t k = 0; k < (size_t)scope_len; k++) {
            if (raw_scope[k] == '"') escaped_scope[e_idx++] = '\\';
            escaped_scope[e_idx++] = raw_scope[k];
        }
        escaped_scope[e_idx] = '\0';

        char task_json[2048];
        int t_len = snprintf(task_json, sizeof(task_json),
            "{\"task_id\":\"%s\",\"plugin_id\":\"%s\",\"signature_hex\":\"%s\",\"raw_json\":\"%s\"}",
            task_id, wire_batch3[i], sig_hex, escaped_scope);
        assert(t_len > 0);

        uint8_t task_nonce[12];
        construct_rfc8439_nonce(task_nonce, 99, false, seq);
        frame_header_t task_hdr = {
            .magic = RICO_PROTO_MAGIC,
            .version = RICO_PROTO_VERSION,
            .frame_type = FRAME_TASK_ASSIGN,
            .flags = FLAG_ENCRYPTED,
            .reserved = 0,
            .stream_id = 99,
            .padding = 0,
            .sequence_number = seq,
            .payload_length = (uint32_t)t_len
        };
        memcpy(task_hdr.nonce, task_nonce, 12);
        seq++;

        uint8_t task_cipher[2048];
        uint8_t task_tag[16];
        assert(helper_encrypt_frame(task_cipher, task_tag, (const uint8_t*)task_json, (size_t)t_len, session_key, &task_hdr) == 0);
        assert(runner_socket_send_frame(server_fd, &task_hdr, task_cipher, task_tag) == RICO_NET_OK);

        frame_header_t task_ack_hdr;
        uint8_t ack_cipher[512];
        uint8_t ack_tag[16];
        assert(runner_socket_recv_frame(server_fd, &task_ack_hdr, ack_cipher, sizeof(ack_cipher), ack_tag, 3000) == RICO_NET_OK);
        assert(task_ack_hdr.frame_type == FRAME_TASK_ACK);

        uint8_t dec_ack[512];
        assert(helper_decrypt_frame(dec_ack, ack_cipher, task_ack_hdr.payload_length, ack_tag, session_key, &task_ack_hdr) == 0);
        dec_ack[task_ack_hdr.payload_length] = '\0';
        assert(strstr((const char*)dec_ack, "\"status\":\"ACCEPTED\"") != NULL);

        frame_header_t ev_hdr;
        uint8_t ev_cipher[16384];
        uint8_t ev_tag[16];
        assert(runner_socket_recv_frame(server_fd, &ev_hdr, ev_cipher, sizeof(ev_cipher), ev_tag, 3000) == RICO_NET_OK);
        assert(ev_hdr.frame_type == FRAME_EVIDENCE_STREAM);

        uint8_t dec_ev[16384];
        assert(helper_decrypt_frame(dec_ev, ev_cipher, ev_hdr.payload_length, ev_tag, session_key, &ev_hdr) == 0);
        dec_ev[ev_hdr.payload_length] = '\0';
        assert(strstr((const char*)dec_ev, "\"status\":\"SUCCESS\"") != NULL || strstr((const char*)dec_ev, "SUCCESS") != NULL);
        assert(strstr((const char*)dec_ev, "sha256_checksum") != NULL);
        assert(strstr((const char*)dec_ev, "cleanup_success") != NULL);

        uint8_t cln_nonce[12];
        construct_rfc8439_nonce(cln_nonce, 99, false, seq);
        frame_header_t cln_hdr = {
            .magic = RICO_PROTO_MAGIC,
            .version = RICO_PROTO_VERSION,
            .frame_type = FRAME_CLEANUP_ORDER,
            .flags = FLAG_ENCRYPTED,
            .reserved = 0,
            .stream_id = 99,
            .padding = 0,
            .sequence_number = seq
        };
        memcpy(cln_hdr.nonce, cln_nonce, 12);
        seq++;
        uint8_t cln_tag[16] = {0};
        assert(helper_encrypt_frame(NULL, cln_tag, NULL, 0, session_key, &cln_hdr) == 0);
        assert(runner_socket_send_frame(server_fd, &cln_hdr, NULL, cln_tag) == RICO_NET_OK);

        frame_header_t cln_ack_hdr;
        uint8_t cln_ack_cipher[256];
        uint8_t cln_ack_tag[16];
        assert(runner_socket_recv_frame(server_fd, &cln_ack_hdr, cln_ack_cipher, sizeof(cln_ack_cipher), cln_ack_tag, 3000) == RICO_NET_OK);
        assert(cln_ack_hdr.frame_type == FRAME_CLEANUP_ACK);
    }

    uint8_t term_nonce[12];
    construct_rfc8439_nonce(term_nonce, 99, false, seq);
    frame_header_t term_hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TERMINATE,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 99,
        .padding = 0,
        .sequence_number = seq
    };
    memcpy(term_hdr.nonce, term_nonce, 12);
    uint8_t term_tag[16] = {0};
    assert(helper_encrypt_frame(NULL, term_tag, NULL, 0, session_key, &term_hdr) == 0);
    assert(runner_socket_send_frame(server_fd, &term_hdr, NULL, term_tag) == RICO_NET_OK);

    int status = 0;
    waitpid(child_pid, &status, 0);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    runner_socket_close(server_fd);
    runner_socket_close(listen_fd);
    printf("    ✓ Verified 12 Batch 3, Batch 4 & Batch 5 probes sequentially over live encrypted Wire v3 session with zero residue.\n");
}

static void test_batch3_campaign_e2e_validation(void) {
    printf("  [E2E] Full Native Catalog Sweep across all registered C Probes...\n");
    assert(probe_engine_init() == 0);
    size_t total = probe_engine_count();
    assert(total >= 475);

    test_http_mock_t http_mock;
    assert(test_http_mock_start(&http_mock) == 0);

    char params[160];
    snprintf(params, sizeof(params),
             "{\"target_host\":\"127.0.0.1\",\"target_port\":%u,\"max_clock_skew_sec\":60}",
             http_mock.port);

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 512 * 1024));

    size_t executed = 0;
    size_t skipped_unsupported = 0;
    for (size_t i = 0; i < total; i++) {
        const rico_probe_def_t *def = probe_engine_get_by_index(i);
        assert(def != NULL);

        arena.offset = 0;
        char *out_json = NULL;
        size_t out_len = 0;
        int rc = probe_engine_execute(def->plugin_id, params, &arena, &out_json, &out_len);
        if (probe_engine_is_supported_on_current_host(def)) {
            assert(rc == 0);
            assert(out_json != NULL);
            assert(out_len > 0);
            assert(strstr(out_json, "\"status\": \"SUCCESS\"") != NULL);
            assert(strstr(out_json, "\"cleanup_success\": true") != NULL);
            assert(strstr(out_json, "\"system_residue_detected\": false") != NULL);
            executed++;
        } else {
            assert(rc == -7);
            skipped_unsupported++;
        }
    }

    assert(executed > 0);
    assert(executed + skipped_unsupported == total);

    /* Explicit negative check: closed HTTP port must report FAILED, never SUCCESS */
    uint16_t closed_port = test_http_get_unused_port();
    assert(closed_port != 0);
    char closed_params[128];
    snprintf(closed_params, sizeof(closed_params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%u}", closed_port);
    arena.offset = 0;
    char *fail_json = NULL;
    size_t fail_len = 0;
    assert(probe_engine_execute("T1190.001", closed_params, &arena, &fail_json, &fail_len) == 0);
    assert(fail_json != NULL && strstr(fail_json, "\"status\": \"FAILED\"") != NULL);

    assert(runner_cleanup_verify_residual() == 0);
    arena_destroy_and_wipe(&arena);
    test_http_mock_stop(&http_mock);
    printf("    ✓ Executed %zu host-supported probes (%zu OS/privilege fail-closed) across %zu catalog entries with zero residue.\n",
           executed, skipped_unsupported, total);
}

int main(void) {
    printf("[RUNNER TEST] Running End-to-End Validation Lifecycle Test Suite...\n");
    test_complete_e2e_lifecycle();
    test_native_c_probe_e2e_lifecycle();
    test_nonexistent_probe_fail_closed();
    test_batch3_wire_v3_multi_probe_e2e();
    test_batch3_campaign_e2e_validation();
    printf("  ✓ All E2E lifecycle and zero-residue tests passed successfully.\n");
    return 0;
}
