#include "crypto.h"
#include "protocol.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>

static void test_sha256(void) {
    printf("  [TEST] SHA-256 FIPS 180-4 known vectors...\n");

    // Test 1: Empty string
    uint8_t hash_empty[32];
    crypto_sha256(hash_empty, (const uint8_t *)"", 0);
    const uint8_t expected_empty[32] = {
        0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
        0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55
    };
    assert(memcmp(hash_empty, expected_empty, 32) == 0);

    // Test 2: "abc"
    uint8_t hash_abc[32];
    crypto_sha256(hash_abc, (const uint8_t *)"abc", 3);
    const uint8_t expected_abc[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    assert(memcmp(hash_abc, expected_abc, 32) == 0);
    printf("    ✓ SHA-256 vectors verified.\n");
}

static void test_hmac_and_hkdf(void) {
    printf("  [TEST] HKDF-SHA256 (RFC 5869)...\n");

    // RFC 5869 Test Case 1
    const uint8_t ikm[22] = {
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b
    };
    const uint8_t salt[13] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c
    };
    const uint8_t info[10] = {
        0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9
    };
    const uint8_t expected_okm1[42] = {
        0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,
        0x2f,0x2a,0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,
        0xec,0xc4,0xc5,0xbf,0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,0x58,0x65
    };

    uint8_t okm1[42];
    assert(crypto_hkdf_sha256(okm1, 42, ikm, sizeof(ikm), salt, sizeof(salt), info, sizeof(info)) == 0);
    assert(memcmp(okm1, expected_okm1, 42) == 0);

    // RFC 5869 Test Case 3 (Zero length salt and info)
    const uint8_t expected_okm3[42] = {
        0x8d, 0xa4, 0xe7, 0x75, 0xa5, 0x63, 0xc1, 0x8f,
        0x71, 0x5f, 0x80, 0x2a, 0x06, 0x3c, 0x5a, 0x31,
        0xb8, 0xa1, 0x1f, 0x5c, 0x5e, 0xe1, 0x87, 0x9e,
        0xc3, 0x45, 0x4e, 0x5f, 0x3c, 0x73, 0x8d, 0x2d,
        0x9d, 0x20, 0x13, 0x95, 0xfa, 0xa4, 0xb6, 0x1a,
        0x96, 0xc8
    };
    uint8_t okm3[42];
    assert(crypto_hkdf_sha256(okm3, 42, ikm, sizeof(ikm), NULL, 0, NULL, 0) == 0);
    assert(memcmp(okm3, expected_okm3, 42) == 0);

    printf("    ✓ RFC 5869 Test Cases 1 and 3 verified.\n");
}

static void test_x25519_and_session_key(void) {
    printf("  [TEST] X25519 key exchange & session key derivation...\n");

    uint8_t alice_pub[32], alice_priv[32];
    uint8_t bob_pub[32], bob_priv[32];

    assert(crypto_generate_x25519_keypair(alice_pub, alice_priv) == 0);
    assert(crypto_generate_x25519_keypair(bob_pub, bob_priv) == 0);

    // Public keys must be non-zero and distinct
    assert(memcmp(alice_pub, bob_pub, 32) != 0);

    uint8_t alice_shared[32];
    uint8_t bob_shared[32];
    assert(crypto_derive_x25519_shared(alice_shared, alice_priv, bob_pub) == 0);
    assert(crypto_derive_x25519_shared(bob_shared, bob_priv, alice_pub) == 0);

    // Mutual shared secrets must be strictly equal
    assert(memcmp(alice_shared, bob_shared, 32) == 0);

    // Derive wire protocol session key using info string "rico-v3-wire-key" and salt
    const char *wire_info = "rico-v3-wire-key";
    uint8_t client_nonce[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    uint8_t alice_session_key[32];
    uint8_t bob_session_key[32];

    assert(crypto_derive_hkdf_session_key(alice_session_key, alice_shared,
                                          client_nonce, sizeof(client_nonce),
                                          (const uint8_t*)wire_info, strlen(wire_info)) == 0);
    assert(crypto_derive_hkdf_session_key(bob_session_key, bob_shared,
                                          client_nonce, sizeof(client_nonce),
                                          (const uint8_t*)wire_info, strlen(wire_info)) == 0);

    assert(memcmp(alice_session_key, bob_session_key, 32) == 0);

    // Verify key derived with salt differs from key derived without salt
    uint8_t no_salt_key[32];
    assert(crypto_derive_hkdf_session_key(no_salt_key, alice_shared,
                                          NULL, 0,
                                          (const uint8_t*)wire_info, strlen(wire_info)) == 0);
    assert(memcmp(alice_session_key, no_salt_key, 32) != 0);

    // Directional session keys (C2S and S2C)
    uint8_t alice_c2s[32], alice_s2c[32];
    uint8_t bob_c2s[32], bob_s2c[32];
    assert(crypto_derive_directional_session_keys(alice_c2s, alice_s2c, alice_shared,
                                                 client_nonce, sizeof(client_nonce)) == 0);
    assert(crypto_derive_directional_session_keys(bob_c2s, bob_s2c, bob_shared,
                                                 client_nonce, sizeof(client_nonce)) == 0);
    assert(memcmp(alice_c2s, bob_c2s, 32) == 0);
    assert(memcmp(alice_s2c, bob_s2c, 32) == 0);
    // C2S must differ from S2C (reflection protection)
    assert(memcmp(alice_c2s, alice_s2c, 32) != 0);

    // Fail-closed test: all-zero peer public key must be rejected
    uint8_t zero_peer_pub[32] = {0};
    uint8_t bad_shared[32];
    assert(crypto_derive_x25519_shared(bad_shared, alice_priv, zero_peer_pub) != 0);

    crypto_secure_wipe(alice_priv, 32);
    crypto_secure_wipe(bob_priv, 32);
    crypto_secure_wipe(alice_shared, 32);
    crypto_secure_wipe(bob_shared, 32);
    printf("    ✓ X25519 ECDH and HKDF session key agreement verified.\n");
}

static void test_ed25519_signature(void) {
    printf("  [TEST] Ed25519 signature & tamper rejection...\n");

    uint8_t seed[32] = {
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x00,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x12
    };
    uint8_t pub[32];
    uint8_t priv[64];
    crypto_generate_ed25519_keypair(pub, priv, seed);

    // 1. Test message hash verification (Phase 3 handshake hash format)
    uint8_t handshake_hash[32];
    const char *handshake_data = "client_pub_bytes || server_pub_bytes || client_nonce";
    crypto_sha256(handshake_hash, (const uint8_t*)handshake_data, strlen(handshake_data));

    uint8_t sig[64];
    crypto_sign_ed25519(sig, priv, handshake_hash, 32);

    // Valid signature must pass
    assert(crypto_verify_ed25519(pub, handshake_hash, sig) == 0);

    // Tampered handshake hash must be rejected (Fail-Closed)
    uint8_t tampered_hash[32];
    memcpy(tampered_hash, handshake_hash, 32);
    tampered_hash[0] ^= 0x01;
    assert(crypto_verify_ed25519(pub, tampered_hash, sig) != 0);

    // Tampered signature bit must be rejected
    uint8_t tampered_sig[64];
    memcpy(tampered_sig, sig, 64);
    tampered_sig[10] ^= 0x80;
    assert(crypto_verify_ed25519(pub, handshake_hash, tampered_sig) != 0);

    // Wrong public key must be rejected
    uint8_t wrong_pub[32];
    memcpy(wrong_pub, pub, 32);
    wrong_pub[5] ^= 0x02;
    assert(crypto_verify_ed25519(wrong_pub, handshake_hash, sig) != 0);

    // 2. Direct message verification
    const char *order_msg = "{\"action\":\"EXECUTE_TASK\",\"task_id\":\"0xbeef\"}";
    uint8_t order_sig[64];
    crypto_sign_ed25519(order_sig, priv, (const uint8_t*)order_msg, strlen(order_msg));
    assert(crypto_verify_ed25519_msg(pub, (const uint8_t*)order_msg, strlen(order_msg), order_sig) == 0);
    assert(crypto_verify_ed25519_msg(pub, (const uint8_t*)"tampered", 8, order_sig) != 0);

    crypto_secure_wipe(priv, 64);
    printf("    ✓ Ed25519 verification and tamper rejection verified.\n");
}

static void test_rfc8439_aead(void) {
    printf("  [TEST] RFC 8439 ChaCha20-Poly1305 AEAD test vector...\n");

    const uint8_t key[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
    };
    const uint8_t nonce[12] = {
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47
    };
    const uint8_t aad[12] = {
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7
    };
    const char *plaintext =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    size_t pt_len = strlen(plaintext);

    const uint8_t expected_tag[16] = {
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
        0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91
    };

    uint8_t ciphertext[256];
    uint8_t tag[16];

    assert(crypto_aead_encrypt(ciphertext, tag,
                               (const uint8_t*)plaintext, pt_len,
                               key, nonce,
                               aad, sizeof(aad)) == 0);

    // Verify tag matches RFC 8439 Section 2.8.2 exactly
    assert(memcmp(tag, expected_tag, 16) == 0);

    // Decrypt and verify matching plaintext
    uint8_t decrypted[256];
    assert(crypto_aead_decrypt(decrypted, ciphertext, pt_len,
                               tag, key, nonce,
                               aad, sizeof(aad)) == 0);
    assert(memcmp(decrypted, plaintext, pt_len) == 0);

    // In-place decryption test
    uint8_t in_place_buf[256];
    memcpy(in_place_buf, ciphertext, pt_len);
    assert(crypto_aead_decrypt(in_place_buf, in_place_buf, pt_len,
                               tag, key, nonce,
                               aad, sizeof(aad)) == 0);
    assert(memcmp(in_place_buf, plaintext, pt_len) == 0);

    // Fail-closed tests:
    // 1. Corrupted ciphertext
    ciphertext[0] ^= 0xFF;
    assert(crypto_aead_decrypt(decrypted, ciphertext, pt_len,
                               tag, key, nonce,
                               aad, sizeof(aad)) != 0);
    ciphertext[0] ^= 0xFF; // restore

    // 2. Corrupted tag
    tag[0] ^= 0xFF;
    assert(crypto_aead_decrypt(decrypted, ciphertext, pt_len,
                               tag, key, nonce,
                               aad, sizeof(aad)) != 0);
    tag[0] ^= 0xFF; // restore

    // 3. Corrupted AAD
    uint8_t bad_aad[12];
    memcpy(bad_aad, aad, 12);
    bad_aad[0] ^= 0x01;
    assert(crypto_aead_decrypt(decrypted, ciphertext, pt_len,
                               tag, key, nonce,
                               bad_aad, sizeof(bad_aad)) != 0);

    // 4. Zero-length payload AEAD encryption and authentication
    uint8_t zero_tag[RICO_AEAD_TAG_SIZE] = {0};
    assert(crypto_aead_encrypt(NULL, zero_tag, NULL, 0, key, nonce, aad, sizeof(aad)) == 0);
    assert(crypto_aead_decrypt(NULL, NULL, 0, zero_tag, key, nonce, aad, sizeof(aad)) == 0);
    zero_tag[0] ^= 0x01;
    assert(crypto_aead_decrypt(NULL, NULL, 0, zero_tag, key, nonce, aad, sizeof(aad)) != 0);

    printf("    ✓ RFC 8439 AEAD encryption, decryption, and fail-closed checks verified.\n");
}

static void test_frame_header_aad_validation(void) {
    printf("  [TEST] Wire Protocol v3 20-byte Frame Header AAD Poly1305 MAC binding...\n");

    uint8_t key[RICO_AEAD_KEY_SIZE] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
    };
    uint8_t nonce[RICO_AEAD_NONCE_SIZE] = {
        0x07, 0x00, 0x00, 0x00,
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47
    };

    const char *payload_text = "{\"command\":\"test_scope_command\",\"task_id\":\"task-test-aad\"}";
    size_t pt_len = strlen(payload_text);

    frame_header_t hdr = {
        .magic = RICO_PROTO_MAGIC,
        .version = RICO_PROTO_VERSION,
        .frame_type = FRAME_TASK_ASSIGN,
        .flags = FLAG_ENCRYPTED,
        .reserved = 0,
        .stream_id = 0x1234,
        .padding = 0,
        .sequence_number = 1001,
        .payload_length = (uint32_t)pt_len
    };
    memcpy(hdr.nonce, nonce, RICO_AEAD_NONCE_SIZE);

    uint8_t aad[RICO_AAD_SIZE];
    assert(frame_header_serialize_aad(&hdr, aad, sizeof(aad)) == 0);

    uint8_t ciphertext[256];
    uint8_t tag[RICO_AEAD_TAG_SIZE];

    // Encrypt with 20-byte AAD
    assert(crypto_aead_encrypt(ciphertext, tag, (const uint8_t*)payload_text, pt_len, key, nonce, aad, sizeof(aad)) == 0);

    // Decrypt with identical AAD: must succeed
    uint8_t decrypted[256];
    assert(crypto_aead_decrypt(decrypted, ciphertext, pt_len, tag, key, nonce, aad, sizeof(aad)) == 0);
    assert(memcmp(decrypted, payload_text, pt_len) == 0);

    // Header tampering checks:
    // 1. Bit-flipping across all 20 bytes of AAD must fail-closed
    for (size_t b = 0; b < RICO_AAD_SIZE; b++) {
        for (int bit = 0; bit < 8; bit++) {
            uint8_t tampered_aad[RICO_AAD_SIZE];
            memcpy(tampered_aad, aad, RICO_AAD_SIZE);
            tampered_aad[b] ^= (uint8_t)(1 << bit);
            assert(crypto_aead_decrypt(decrypted, ciphertext, pt_len, tag, key, nonce, tampered_aad, sizeof(tampered_aad)) != 0);
        }
    }

    // 2. Tampering specific header logical fields
    frame_header_t tampered_hdr = hdr;
    tampered_hdr.sequence_number = 1002; // different sequence number
    uint8_t bad_aad_seq[RICO_AAD_SIZE];
    assert(frame_header_serialize_aad(&tampered_hdr, bad_aad_seq, sizeof(bad_aad_seq)) == 0);
    assert(crypto_aead_decrypt(decrypted, ciphertext, pt_len, tag, key, nonce, bad_aad_seq, sizeof(bad_aad_seq)) != 0);

    tampered_hdr = hdr;
    tampered_hdr.stream_id = 0x5678; // different stream ID
    uint8_t bad_aad_stream[RICO_AAD_SIZE];
    assert(frame_header_serialize_aad(&tampered_hdr, bad_aad_stream, sizeof(bad_aad_stream)) == 0);
    assert(crypto_aead_decrypt(decrypted, ciphertext, pt_len, tag, key, nonce, bad_aad_stream, sizeof(bad_aad_stream)) != 0);

    tampered_hdr = hdr;
    tampered_hdr.frame_type = FRAME_ABORT_EMERGENCY; // different frame type
    uint8_t bad_aad_type[RICO_AAD_SIZE];
    assert(frame_header_serialize_aad(&tampered_hdr, bad_aad_type, sizeof(bad_aad_type)) == 0);
    assert(crypto_aead_decrypt(decrypted, ciphertext, pt_len, tag, key, nonce, bad_aad_type, sizeof(bad_aad_type)) != 0);

    printf("    ✓ 20-byte Frame Header AAD bit-level Poly1305 authentication verified.\n");
}

static void test_ephemeral_evidence_attestation(void) {
    printf("  [TEST] Ephemeral Ed25519 evidence attestation & tamper rejection...\n");

    uint8_t pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t priv[RICO_ED25519_PRIVKEY_SIZE];
    assert(crypto_generate_ephemeral_ed25519_keypair(pub, priv) == 0);

    const char *task_id = "task-attest-test-42";
    uint32_t chunk_seq = 0;
    const char *artifact_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    // 1. Sign attestation
    uint8_t sig[RICO_ED25519_SIG_SIZE];
    assert(crypto_sign_evidence_attestation(sig, priv, task_id, chunk_seq, artifact_sha) == 0);

    // 2. Verify valid attestation
    assert(crypto_verify_evidence_attestation(pub, sig, task_id, chunk_seq, artifact_sha) == 0);

    // 3. Tamper tests (Fail-Closed)
    // Altered TaskID
    assert(crypto_verify_evidence_attestation(pub, sig, "task-attest-test-99", chunk_seq, artifact_sha) != 0);

    // Altered ChunkSeq
    assert(crypto_verify_evidence_attestation(pub, sig, task_id, chunk_seq + 1, artifact_sha) != 0);

    // Altered ArtifactSHA
    const char *corrupted_sha = "0000000000000000000000000000000000000000000000000000000000000000";
    assert(crypto_verify_evidence_attestation(pub, sig, task_id, chunk_seq, corrupted_sha) != 0);

    // Corrupted signature bit
    uint8_t corrupted_sig[RICO_ED25519_SIG_SIZE];
    memcpy(corrupted_sig, sig, sizeof(sig));
    corrupted_sig[15] ^= 0x40;
    assert(crypto_verify_evidence_attestation(pub, corrupted_sig, task_id, chunk_seq, artifact_sha) != 0);

    // Corrupted public key bit
    uint8_t corrupted_pub[RICO_ED25519_PUBKEY_SIZE];
    memcpy(corrupted_pub, pub, sizeof(pub));
    corrupted_pub[7] ^= 0x08;
    assert(crypto_verify_evidence_attestation(corrupted_pub, sig, task_id, chunk_seq, artifact_sha) != 0);

    // Ephemeral wipe
    crypto_secure_wipe(priv, sizeof(priv));
    crypto_secure_wipe(pub, sizeof(pub));
    printf("    ✓ Ephemeral Ed25519 attestation generation, signing and verification passed.\n");
}

int main(void) {
    printf("[RUNNER TEST] Running standalone C crypto tests...\n");
    test_sha256();
    test_hmac_and_hkdf();
    test_x25519_and_session_key();
    test_ed25519_signature();
    test_rfc8439_aead();
    test_frame_header_aad_validation();
    test_ephemeral_evidence_attestation();
    printf("  ✓ All crypto tests passed successfully.\n");
    return 0;
}
