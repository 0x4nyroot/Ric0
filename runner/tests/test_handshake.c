#include "handshake.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>

static void test_normal_handshake_flow(void) {
    printf("  [TEST] Mutual X25519 + Ed25519 handshake flow...\n");

    // 1. Setup Control Plane Master Keypair
    uint8_t cp_seed[32] = {
        0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01,0x02,
        0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,
        0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,
        0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x10
    };
    uint8_t cp_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t cp_priv[RICO_ED25519_PRIVKEY_SIZE];
    crypto_generate_ed25519_keypair(cp_pub, cp_priv, cp_seed);

    // 2. Initialize Runner Client Context
    handshake_client_ctx_t client;
    assert(handshake_client_init(&client, cp_pub, 1) == HANDSHAKE_OK);
    assert(client.state == HANDSHAKE_STATE_INIT);

    // 3. Client generates FRAME_HANDSHAKE_INIT
    frame_header_t init_hdr;
    uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE];
    assert(handshake_client_create_init_frame(&client, &init_hdr, init_payload) == HANDSHAKE_OK);
    assert(init_hdr.frame_type == FRAME_HANDSHAKE_INIT);
    assert(init_hdr.payload_length == RICO_HANDSHAKE_INIT_PAYLOAD_SIZE);
    assert(client.state == HANDSHAKE_STATE_WAIT_RESP);

    // 4. Server receives INIT and generates RESP
    uint8_t resp_payload[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    uint8_t server_session_key[RICO_AEAD_KEY_SIZE];
    assert(handshake_server_simulate_response(init_payload, cp_priv, resp_payload, server_session_key) == HANDSHAKE_OK);

    frame_header_t resp_hdr;
    memset(&resp_hdr, 0, sizeof(resp_hdr));
    resp_hdr.magic = RICO_PROTO_MAGIC;
    resp_hdr.version = RICO_PROTO_VERSION;
    resp_hdr.frame_type = FRAME_HANDSHAKE_RESP;
    resp_hdr.payload_length = RICO_HANDSHAKE_RESP_PAYLOAD_SIZE;

    // 5. Client processes RESP and verifies CP signature
    assert(handshake_client_process_resp_frame(&client, &resp_hdr, resp_payload, sizeof(resp_payload)) == HANDSHAKE_OK);
    assert(client.state == HANDSHAKE_STATE_ESTABLISHED);
    assert(client.established == true);

    // 6. Verify symmetric session key matches server session key
    assert(memcmp(client.session_key, server_session_key, RICO_AEAD_KEY_SIZE) == 0);

    // 7. Client generates encrypted FRAME_SESSION_ESTABLISHED
    frame_header_t estab_hdr;
    uint8_t enc_payload[RICO_HANDSHAKE_ESTAB_PAYLOAD_SIZE];
    uint8_t tag[RICO_AEAD_TAG_SIZE];
    assert(handshake_client_create_estab_frame(&client, &estab_hdr, enc_payload, tag) == HANDSHAKE_OK);
    assert(estab_hdr.frame_type == FRAME_SESSION_ESTABLISHED);
    assert((estab_hdr.flags & FLAG_ENCRYPTED) != 0);

    // Server decrypts and verifies the established frame
    uint8_t dec_payload[RICO_HANDSHAKE_ESTAB_PAYLOAD_SIZE];
    uint8_t estab_aad[RICO_AAD_SIZE];
    assert(frame_header_serialize_aad(&estab_hdr, estab_aad, sizeof(estab_aad)) == 0);
    assert(crypto_aead_decrypt(dec_payload, enc_payload, sizeof(enc_payload),
                               tag, server_session_key, estab_hdr.nonce, estab_aad, sizeof(estab_aad)) == 0);
    assert(strcmp((const char*)dec_payload, "RICO_SESSION_OK_V3") == 0);

    // Clean up local metadata handshake test
    char local_ips[2][64] = {"127.0.0.1", "10.20.30.40"};
    uint8_t meta_enc[RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD];
    size_t meta_len = 0;
    frame_header_t meta_hdr;
    uint8_t meta_tag[RICO_AEAD_TAG_SIZE];
    assert(handshake_client_create_estab_frame_with_ips(&client, (const char (*)[64])local_ips, 2,
                                                        &meta_hdr, meta_enc, sizeof(meta_enc),
                                                        &meta_len, meta_tag) == HANDSHAKE_OK);
    assert(meta_len > RICO_HANDSHAKE_ESTAB_PAYLOAD_SIZE);
    uint8_t meta_dec[RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD];
    uint8_t meta_aad[RICO_AAD_SIZE];
    assert(frame_header_serialize_aad(&meta_hdr, meta_aad, sizeof(meta_aad)) == 0);
    assert(crypto_aead_decrypt(meta_dec, meta_enc, meta_len,
                               meta_tag, server_session_key, meta_hdr.nonce, meta_aad, sizeof(meta_aad)) == 0);
    meta_dec[meta_len] = '\0';
    assert(strstr((const char*)meta_dec, "RICO_SESSION_OK_V3|{\"local_ips\":[\"127.0.0.1\",\"10.20.30.40\"]}") != NULL);

    // Clean up
    handshake_client_wipe(&client);
    crypto_secure_wipe(cp_priv, sizeof(cp_priv));
    crypto_secure_wipe(server_session_key, sizeof(server_session_key));
    printf("    ✓ Mutual handshake, key agreement, and confirmation verified.\n");
}

static void test_mitm_and_forgery_rejection(void) {
    printf("  [TEST] MITM tamper rejection and fail-closed defense...\n");

    uint8_t legitimate_seed[32] = {0x01, 0x02, 0x03, 0x04};
    uint8_t cp_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t cp_priv[RICO_ED25519_PRIVKEY_SIZE];
    crypto_generate_ed25519_keypair(cp_pub, cp_priv, legitimate_seed);

    uint8_t attacker_seed[32] = {0x99, 0x88, 0x77, 0x66};
    uint8_t att_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t att_priv[RICO_ED25519_PRIVKEY_SIZE];
    crypto_generate_ed25519_keypair(att_pub, att_priv, attacker_seed);

    // 1. Attacker signs with rogue private key
    handshake_client_ctx_t client;
    assert(handshake_client_init(&client, cp_pub, 1) == HANDSHAKE_OK);

    frame_header_t init_hdr;
    uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE];
    assert(handshake_client_create_init_frame(&client, &init_hdr, init_payload) == HANDSHAKE_OK);

    uint8_t fake_resp[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    uint8_t fake_session_key[RICO_AEAD_KEY_SIZE];
    assert(handshake_server_simulate_response(init_payload, att_priv, fake_resp, fake_session_key) == HANDSHAKE_OK);

    frame_header_t resp_hdr;
    memset(&resp_hdr, 0, sizeof(resp_hdr));
    resp_hdr.frame_type = FRAME_HANDSHAKE_RESP;
    resp_hdr.payload_length = RICO_HANDSHAKE_RESP_PAYLOAD_SIZE;

    // Client must reject rogue signature (Fail-Closed)
    int rc = handshake_client_process_resp_frame(&client, &resp_hdr, fake_resp, sizeof(fake_resp));
    assert(rc == HANDSHAKE_ERR_SIG_VERIFY_FAIL);
    assert(client.state == HANDSHAKE_STATE_FAILED);
    assert(client.established == false);

    // 2. Tampered server ephemeral public key
    assert(handshake_client_init(&client, cp_pub, 1) == HANDSHAKE_OK);
    assert(handshake_client_create_init_frame(&client, &init_hdr, init_payload) == HANDSHAKE_OK);

    uint8_t real_resp[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    assert(handshake_server_simulate_response(init_payload, cp_priv, real_resp, fake_session_key) == HANDSHAKE_OK);

    // Flip 1 bit in server public key
    real_resp[5] ^= 0x01;
    rc = handshake_client_process_resp_frame(&client, &resp_hdr, real_resp, sizeof(real_resp));
    assert(rc == HANDSHAKE_ERR_SIG_VERIFY_FAIL);
    assert(client.state == HANDSHAKE_STATE_FAILED);

    // 3. Invalid frame type sent during handshake
    assert(handshake_client_init(&client, cp_pub, 1) == HANDSHAKE_OK);
    assert(handshake_client_create_init_frame(&client, &init_hdr, init_payload) == HANDSHAKE_OK);
    resp_hdr.frame_type = FRAME_TASK_ASSIGN;
    rc = handshake_client_process_resp_frame(&client, &resp_hdr, real_resp, sizeof(real_resp));
    assert(rc == HANDSHAKE_ERR_BAD_FRAME_TYPE);

    printf("    ✓ MITM attacks and tampered signatures strictly rejected (Fail-Closed).\n");
}

int main(void) {
    printf("[RUNNER TEST] Running handshake FSM tests...\n");
    test_normal_handshake_flow();
    test_mitm_and_forgery_rejection();
    printf("  ✓ All handshake FSM and verification tests passed successfully.\n");
    return 0;
}
