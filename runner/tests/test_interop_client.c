#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "network.h"
#include "handshake.h"
#include "protocol.h"
#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>

static int hex_char_to_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_hex_32(const char *hex_str, uint8_t out[32]) {
    if (!hex_str || strlen(hex_str) != 64) return false;
    for (size_t i = 0; i < 32; i++) {
        int hi = hex_char_to_val(hex_str[i * 2]);
        int lo = hex_char_to_val(hex_str[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static size_t base64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_max) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t out_len = 4 * ((in_len + 2) / 3);
    if (out_max < out_len + 1) return 0;
    size_t i = 0, j = 0;
    while (i < in_len) {
        size_t rem = in_len - i;
        uint32_t oct_a = in[i++];
        uint32_t oct_b = (rem > 1) ? in[i++] : 0;
        uint32_t oct_c = (rem > 2) ? in[i++] : 0;
        uint32_t triple = (oct_a << 16) | (oct_b << 8) | oct_c;
        out[j++] = tbl[(triple >> 18) & 0x3F];
        out[j++] = tbl[(triple >> 12) & 0x3F];
        out[j++] = (rem > 1) ? tbl[(triple >> 6) & 0x3F] : '=';
        out[j++] = (rem > 2) ? tbl[triple & 0x3F] : '=';
    }
    out[j] = '\0';
    return j;
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        printf("[INFO] Interop client test harness ready.\n");
        return 0;
    }

    int port = atoi(argv[1]);
    const char *hex_pub = argv[2];

    uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE];
    if (!parse_hex_32(hex_pub, cp_master_pubkey)) {
        fprintf(stderr, "[ERROR] Invalid hex Ed25519 public key\n");
        return 1;
    }

    uint32_t stream_id = 101;
    handshake_client_ctx_t ctx;
    if (handshake_client_init(&ctx, cp_master_pubkey, stream_id) != HANDSHAKE_OK) {
        fprintf(stderr, "[ERROR] Handshake client init failed\n");
        return 2;
    }

    // 1. TCP Soket Bağlantısı
    int fd = runner_socket_connect("127.0.0.1", (uint16_t)port, 4000);
    if (fd < 0) {
        fprintf(stderr, "[ERROR] TCP connect to 127.0.0.1:%d failed (rc=%d)\n", port, fd);
        handshake_client_wipe(&ctx);
        return 3;
    }

    // 2. FRAME_HANDSHAKE_INIT Çerçevesi Gönderimi
    frame_header_t init_hdr;
    uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE];
    if (handshake_client_create_init_frame(&ctx, &init_hdr, init_payload) != HANDSHAKE_OK) {
        fprintf(stderr, "[ERROR] Create init frame failed\n");
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 4;
    }

    if (runner_socket_send_frame(fd, &init_hdr, init_payload, NULL) != RICO_NET_OK) {
        fprintf(stderr, "[ERROR] Send init frame failed\n");
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 5;
    }

    // 3. FRAME_HANDSHAKE_RESP Çerçevesi Kabulü ve Doğrulama
    frame_header_t resp_hdr;
    uint8_t resp_payload[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    uint8_t resp_tag[RICO_AEAD_TAG_SIZE];
    if (runner_socket_recv_frame(fd, &resp_hdr, resp_payload, sizeof(resp_payload), resp_tag, 4000) != RICO_NET_OK) {
        fprintf(stderr, "[ERROR] Recv resp frame failed\n");
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 6;
    }

    if (handshake_client_process_resp_frame(&ctx, &resp_hdr, resp_payload, resp_hdr.payload_length) != HANDSHAKE_OK) {
        fprintf(stderr, "[ERROR] Process resp frame failed\n");
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 7;
    }

    // 4. FRAME_SESSION_ESTABLISHED Gönderimi
    frame_header_t estab_hdr;
    uint8_t estab_enc[RICO_HANDSHAKE_ESTAB_PAYLOAD_SIZE];
    uint8_t estab_tag[RICO_AEAD_TAG_SIZE];
    if (handshake_client_create_estab_frame(&ctx, &estab_hdr, estab_enc, estab_tag) != HANDSHAKE_OK) {
        fprintf(stderr, "[ERROR] Create estab frame failed\n");
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 8;
    }

    if (runner_socket_send_frame(fd, &estab_hdr, estab_enc, estab_tag) != RICO_NET_OK) {
        fprintf(stderr, "[ERROR] Send estab frame failed\n");
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 9;
    }

    // 5. Sunucudan Şifreli FRAME_TASK_ASSIGN Çerçevesi Alma
    frame_header_t task_hdr;
    uint8_t task_enc[2048];
    uint8_t task_tag[RICO_AEAD_TAG_SIZE];
    if (runner_socket_recv_frame(fd, &task_hdr, task_enc, sizeof(task_enc), task_tag, 4000) != RICO_NET_OK) {
        fprintf(stderr, "[ERROR] Recv task assign failed\n");
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 10;
    }

    if (task_hdr.frame_type != FRAME_TASK_ASSIGN) {
        fprintf(stderr, "[ERROR] Unexpected frame type 0x%02X (expected FRAME_TASK_ASSIGN)\n", task_hdr.frame_type);
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 11;
    }

    uint8_t task_plain[2048] = {0};
    uint8_t task_aad[RICO_AAD_SIZE];
    if (frame_header_serialize_aad(&task_hdr, task_aad, sizeof(task_aad)) != 0 ||
        crypto_aead_decrypt(task_plain, task_enc, task_hdr.payload_length, task_tag, ctx.session_key, task_hdr.nonce, task_aad, sizeof(task_aad)) != 0) {
        fprintf(stderr, "[ERROR] Decrypt task assign payload failed\n");
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 12;
    }

    // 6. Şifreli FRAME_EVIDENCE_STREAM Gönderimi ile Ephemeral Ed25519 Tasdiki
    uint8_t attest_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t attest_priv[RICO_ED25519_PRIVKEY_SIZE];
    if (crypto_generate_ephemeral_ed25519_keypair(attest_pub, attest_priv) != 0) {
        fprintf(stderr, "[ERROR] Ephemeral attestation keygen failed\n");
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 17;
    }

    const char *task_id_str = "task-interop-001";
    uint32_t chunk_idx = 0;
    const char *checksum_str = "43e72a96c0ae65846124c90c09a566c9e5d68bc7c92317d426eaf7153efeeb01";
    uint8_t attest_sig[RICO_ED25519_SIG_SIZE];
    if (crypto_sign_evidence_attestation(attest_sig, attest_priv, task_id_str, chunk_idx, checksum_str) != 0) {
        fprintf(stderr, "[ERROR] Ephemeral attestation sign failed\n");
        crypto_secure_wipe(attest_priv, sizeof(attest_priv));
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 18;
    }
    crypto_secure_wipe(attest_priv, sizeof(attest_priv)); // Wipe private key immediately (Zero Residue)

    char pub_b64[64] = {0};
    char sig_b64[128] = {0};
    base64_encode(attest_pub, sizeof(attest_pub), pub_b64, sizeof(pub_b64));
    base64_encode(attest_sig, sizeof(attest_sig), sig_b64, sizeof(sig_b64));

    char evidence_json[2048];
    snprintf(evidence_json, sizeof(evidence_json),
             "{\"task_id\":\"%s\",\"chunk_index\":%u,\"total_chunks\":1,\"is_last_chunk\":true,\"sha256_checksum\":\"%s\",\"data\":\"dGVzdF9ldmlkZW5jZV9kYXRh\",\"attestation_public_key\":\"%s\",\"attestation_signature\":\"%s\"}",
             task_id_str, chunk_idx, checksum_str, pub_b64, sig_b64);
    size_t ev_len = strlen(evidence_json);

    uint8_t ev_nonce[RICO_AEAD_NONCE_SIZE];
    construct_rfc8439_nonce(ev_nonce, ctx.stream_id, true, ctx.sequence_counter);

    frame_header_t ev_hdr;
    memset(&ev_hdr, 0, sizeof(ev_hdr));
    ev_hdr.magic = RICO_PROTO_MAGIC;
    ev_hdr.version = RICO_PROTO_VERSION;
    ev_hdr.frame_type = FRAME_EVIDENCE_STREAM;
    ev_hdr.flags = FLAG_ENCRYPTED | FLAG_LAST_CHUNK;
    ev_hdr.stream_id = (uint16_t)(ctx.stream_id & 0xFFFF);
    ev_hdr.sequence_number = ctx.sequence_counter++;
    ev_hdr.payload_length = (uint32_t)ev_len;
    memcpy(ev_hdr.nonce, ev_nonce, RICO_AEAD_NONCE_SIZE);

    uint8_t ev_enc[1024];
    uint8_t ev_tag[RICO_AEAD_TAG_SIZE];
    uint8_t ev_aad[RICO_AAD_SIZE];
    if (frame_header_serialize_aad(&ev_hdr, ev_aad, sizeof(ev_aad)) != 0 ||
        crypto_aead_encrypt(ev_enc, ev_tag, (const uint8_t*)evidence_json, ev_len, ctx.session_key, ev_nonce, ev_aad, sizeof(ev_aad)) != 0) {
        fprintf(stderr, "[ERROR] Encrypt evidence frame failed\n");
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 13;
    }

    if (runner_socket_send_frame(fd, &ev_hdr, ev_enc, ev_tag) != RICO_NET_OK) {
        fprintf(stderr, "[ERROR] Send evidence frame failed\n");
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 14;
    }

    // 7. Sunucudan Şifreli FRAME_EVIDENCE_ACK Kabulü
    frame_header_t ack_hdr;
    uint8_t ack_enc[1024];
    uint8_t ack_tag[RICO_AEAD_TAG_SIZE];
    if (runner_socket_recv_frame(fd, &ack_hdr, ack_enc, sizeof(ack_enc), ack_tag, 4000) != RICO_NET_OK) {
        fprintf(stderr, "[ERROR] Recv evidence ack failed\n");
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 15;
    }

    if (ack_hdr.frame_type != FRAME_EVIDENCE_ACK) {
        fprintf(stderr, "[ERROR] Unexpected frame type 0x%02X (expected FRAME_EVIDENCE_ACK)\n", ack_hdr.frame_type);
        runner_socket_close(fd);
        handshake_client_wipe(&ctx);
        return 16;
    }

    // 8. Sunucudan FRAME_TERMINATE veya Kapanış Bekle
    frame_header_t term_hdr;
    uint8_t term_enc[512];
    uint8_t term_tag[RICO_AEAD_TAG_SIZE];
    int term_rc = runner_socket_recv_frame(fd, &term_hdr, term_enc, sizeof(term_enc), term_tag, 4000);
    if (term_rc == RICO_NET_OK) {
        if (term_hdr.frame_type != FRAME_TERMINATE) {
            fprintf(stderr, "[WARN] Received frame type 0x%02X before close\n", term_hdr.frame_type);
        }
    }

    // 9. Sıfır Kalıntı İlkesi ile Temiz Çıkış
    handshake_client_wipe(&ctx);
    runner_socket_close(fd);
    printf("[INTEROP C CLIENT] Interop exchange completed successfully with 0 residue.\n");
    return 0;
}
