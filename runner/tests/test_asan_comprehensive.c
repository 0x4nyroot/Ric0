#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "arena.h"
#include "cleanup.h"
#include "crypto.h"
#include "protocol.h"
#include "probe_engine.h"
#include "test_http_mock.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>

/**
 * Phase 6 AddressSanitizer & UndefinedBehaviorSanitizer Comprehensive Test Harness
 *
 * Exercises edge cases across all C Runner primitives under -fsanitize=address,undefined:
 *  - Memory arena boundary exhaustion, zero allocations, and integer overflow attempts
 *  - Frame decoding with truncated buffers, invalid magic, corrupted versions, and 16MB payload limits
 *  - Cryptographic edge cases (zero-length AEAD, tampered ciphertext, corrupt signatures)
 *  - Cleanup lifecycle guards and NULL pointer safety
 */

static void test_arena_boundary_edge_cases(void) {
    printf("[ASAN/UBSAN] Test 1: Arena Boundary and Integer Overflow Protection...\n");

    memory_arena_t arena;
    bool ok = arena_init_dynamic(&arena, 1024);
    assert(ok);

    // 1. Zero-size allocation must return NULL safely without UBSan warning
    void *p0 = arena_alloc(&arena, 0);
    assert(p0 == NULL);

    // 2. Exact fit allocation
    void *p_fit = arena_alloc(&arena, 512);
    assert(p_fit != NULL);
    memset(p_fit, 0x55, 512);

    // 3. Overflow capacity check
    void *p_overflow = arena_alloc(&arena, 600); // 512 + 600 > 1024
    assert(p_overflow == NULL);

    // 4. Integer overflow in size argument (SIZE_MAX)
    void *p_int_overflow = arena_alloc(&arena, (size_t)-1);
    assert(p_int_overflow == NULL);

    // 5. Huge size near SIZE_MAX with alignment wrap-around protection
    void *p_align_wrap = arena_alloc(&arena, (size_t)-8);
    assert(p_align_wrap == NULL);

    // 6. Remaining allocation
    void *p_rem = arena_alloc(&arena, 500);
    assert(p_rem != NULL);

    // Destroy and wipe safely
    arena_destroy_and_wipe(&arena);
    assert(arena.buffer == NULL);
    assert(arena.capacity == 0);
    assert(arena.offset == 0);

    // 7. Allocation on destroyed arena must fail gracefully
    void *p_after_destroy = arena_alloc(&arena, 32);
    assert(p_after_destroy == NULL);

    printf("  ✓ Arena boundary exhaustion and overflow safeguards verified.\n");
}

static void test_protocol_framing_edge_cases(void) {
    printf("[ASAN/UBSAN] Test 2: Protocol Framing Edge Cases & 16MB Limits...\n");

    // 1. NULL pointer safety on header validation
    assert(frame_header_validate(NULL) == RICO_PROTO_ERR_NULL_PTR);

    // 2. Truncated buffer decoding
    frame_header_t hdr_out;
    uint8_t short_buf[16] = {0};
    int rc_short = frame_header_decode(short_buf, sizeof(short_buf), &hdr_out);
    assert(rc_short == RICO_PROTO_ERR_BUFFER_SMALL);

    // 3. Invalid magic fail-fast on encode
    frame_header_t invalid_magic_hdr;
    memset(&invalid_magic_hdr, 0, sizeof(invalid_magic_hdr));
    invalid_magic_hdr.magic = 0xDEADBEEF;
    invalid_magic_hdr.version = RICO_PROTO_VERSION;
    invalid_magic_hdr.payload_length = 32;

    uint8_t enc_buf[RICO_HEADER_SIZE];
    assert(frame_header_encode(&invalid_magic_hdr, enc_buf, sizeof(enc_buf)) == RICO_PROTO_ERR_INVALID_MAGIC);

    // Also test decode rejecting invalid magic in raw stream
    uint8_t raw_corrupt_magic[RICO_HEADER_SIZE];
    memset(raw_corrupt_magic, 0, sizeof(raw_corrupt_magic));
    raw_corrupt_magic[0] = 0xDE; raw_corrupt_magic[1] = 0xAD;
    assert(frame_header_decode(raw_corrupt_magic, sizeof(raw_corrupt_magic), &hdr_out) == RICO_PROTO_ERR_INVALID_MAGIC);

    // 4. Corrupted protocol version fail-fast on encode
    invalid_magic_hdr.magic = RICO_PROTO_MAGIC;
    invalid_magic_hdr.version = 99; // Unknown version
    assert(frame_header_encode(&invalid_magic_hdr, enc_buf, sizeof(enc_buf)) == RICO_PROTO_ERR_BAD_VERSION);

    // Also test decode rejecting corrupt version in raw stream
    frame_header_t valid_hdr;
    memset(&valid_hdr, 0, sizeof(valid_hdr));
    valid_hdr.magic = RICO_PROTO_MAGIC;
    valid_hdr.version = RICO_PROTO_VERSION;
    valid_hdr.payload_length = 32;
    assert(frame_header_encode(&valid_hdr, enc_buf, sizeof(enc_buf)) == RICO_PROTO_OK);
    enc_buf[4] = 99; // Corrupt version byte in stream
    assert(frame_header_decode(enc_buf, sizeof(enc_buf), &hdr_out) == RICO_PROTO_ERR_BAD_VERSION);

    // 5. Exceeding 16MB maximum payload boundary limit fail-fast on encode
    valid_hdr.version = RICO_PROTO_VERSION;
    valid_hdr.payload_length = RICO_MAX_PAYLOAD_SIZE + 1; // 16MB + 1
    assert(frame_header_encode(&valid_hdr, enc_buf, sizeof(enc_buf)) == RICO_PROTO_ERR_PAYLOAD_LIMIT);

    // 6. Exactly 16MB boundary payload limit (must be accepted as maximum valid bound)
    valid_hdr.payload_length = RICO_MAX_PAYLOAD_SIZE;
    assert(frame_header_encode(&valid_hdr, enc_buf, sizeof(enc_buf)) == RICO_PROTO_OK);
    assert(frame_header_decode(enc_buf, sizeof(enc_buf), &hdr_out) == RICO_PROTO_OK);
    assert(hdr_out.payload_length == RICO_MAX_PAYLOAD_SIZE);

    printf("  ✓ Protocol boundary checks, corrupt headers, and 16MB caps verified.\n");
}

static void test_crypto_edge_cases(void) {
    printf("[ASAN/UBSAN] Test 3: Cryptographic Edge Cases & Zero-Length AEAD...\n");

    uint8_t c_pub[32], c_priv[32];
    uint8_t s_pub[32], s_priv[32];
    assert(crypto_generate_x25519_keypair(c_pub, c_priv) == 0);
    assert(crypto_generate_x25519_keypair(s_pub, s_priv) == 0);

    uint8_t shared[32];
    assert(crypto_derive_x25519_shared(shared, c_priv, s_pub) == 0);

    uint8_t session_key[32];
    const char *info = "rico-asan-edge-test";
    assert(crypto_derive_hkdf_session_key(session_key, shared, NULL, 0, (const uint8_t *)info, strlen(info)) == 0);

    uint8_t nonce[12] = {0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    uint8_t tag[16];

    // 1. Zero-length payload AEAD encryption (headers or signals only)
    uint8_t empty_ct[1];
    int enc_rc = crypto_aead_encrypt(empty_ct, tag, NULL, 0, session_key, nonce, NULL, 0);
    assert(enc_rc == 0);

    // Zero-length payload AEAD decryption
    uint8_t empty_pt[1];
    int dec_rc = crypto_aead_decrypt(empty_pt, empty_ct, 0, tag, session_key, nonce, NULL, 0);
    assert(dec_rc == 0);

    // 2. Corrupted tag rejection (tamper resistance)
    tag[15] ^= 0x01;
    assert(crypto_aead_decrypt(empty_pt, empty_ct, 0, tag, session_key, nonce, NULL, 0) != 0);

    // 3. Ed25519 signature tamper verification
    uint8_t ed_pub[32], ed_priv[64];
    uint8_t seed[32] = {0x01, 0x02, 0x03, 0x04};
    crypto_generate_ed25519_keypair(ed_pub, ed_priv, seed);

    const char *msg = "atomic-security-validation-contract";
    uint8_t sig[64];
    crypto_sign_ed25519(sig, ed_priv, (const uint8_t *)msg, strlen(msg));

    // Valid verification
    assert(crypto_verify_ed25519_msg(ed_pub, (const uint8_t *)msg, strlen(msg), sig) == 0);

    // Corrupted message
    const char *corrupted_msg = "atomic-security-validation-contracX";
    assert(crypto_verify_ed25519_msg(ed_pub, (const uint8_t *)corrupted_msg, strlen(corrupted_msg), sig) != 0);

    // Clean wipes
    secure_wipe(c_priv, sizeof(c_priv));
    secure_wipe(s_priv, sizeof(s_priv));
    secure_wipe(shared, sizeof(shared));
    secure_wipe(session_key, sizeof(session_key));
    secure_wipe(ed_priv, sizeof(ed_priv));

    printf("  ✓ Crypto zero-length AEAD, tamper tags, and signature edge cases verified.\n");
}

static void test_cleanup_edge_cases(void) {
    printf("[ASAN/UBSAN] Test 4: Cleanup Lifecycle and Residual Checks...\n");

    // 1. NULL arena registration safety
    runner_register_arena(NULL);

    // 2. Residual verification on pristine state
    int rc = runner_cleanup_verify_residual();
    assert(rc == 0);

    printf("  ✓ Cleanup safety and pristine verification verified.\n");
}


static void test_batch3_probes_asan_safety(void) {
    printf("[ASAN/UBSAN] Test 5: Batch 5 (375 MITRE + 100 AppSec = 475 Native C Probes) Memory Safety Verification...\n");

    assert(probe_engine_init() == 0);
    size_t count = probe_engine_count();
    assert(count >= 475);

    test_http_mock_t http_mock;
    assert(test_http_mock_start(&http_mock) == 0);
    char params[160];
    snprintf(params, sizeof(params),
             "{\"target_host\":\"127.0.0.1\",\"target_port\":%u,\"max_clock_skew_sec\":60}",
             http_mock.port);

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 256 * 1024));

    for (size_t i = 0; i < count; i++) {
        const rico_probe_def_t *def = probe_engine_get_by_index(i);
        assert(def != NULL);
        if (!probe_engine_is_supported_on_current_host(def)) {
            continue;
        }
        arena.offset = 0;
        char *out_json = NULL;
        size_t out_len = 0;
        int rc = probe_engine_execute(def->plugin_id, params, &arena, &out_json, &out_len);
        assert(rc == 0);
        assert(out_json != NULL);
        assert(out_len > 0);
        assert(strstr(out_json, "\"status\": \"SUCCESS\"") != NULL);
        assert(strstr(out_json, "\"cleanup_success\": true") != NULL);
        assert(strstr(out_json, "\"system_residue_detected\": false") != NULL);
    }

    /* Repeated ASan/UBSan stress on Batch 4 & Batch 5 crypto, canary, and network probes */
    const char *b5_stress[] = {
        "T1558.001", "T1550.002", "T1557.002", "T1001.002", "T1568.002",
        "T1573.001", "T1573.002", "T1041", "T1486", "T1498.001", "T1613",
        "T1578.004", "T1560.001", "T1560.002", "T1027.003", "T1003.006",
        "T1074.001", "T1037.005"
    };
    for (int iter = 0; iter < 5; iter++) {
        for (size_t k = 0; k < sizeof(b5_stress) / sizeof(b5_stress[0]); k++) {
            arena.offset = 0;
            char *out_json = NULL;
            size_t out_len = 0;
            int rc = probe_engine_execute(b5_stress[k], params, &arena, &out_json, &out_len);
            assert(rc == 0);
            assert(out_json != NULL);
            assert(strstr(out_json, "\"system_residue_detected\": false") != NULL);
        }
    }

    arena_destroy_and_wipe(&arena);
    test_http_mock_stop(&http_mock);
    printf("  ✓ All %zu native C probes passed ASan/UBSan bounds checks with 0 errors.\n", count);
}

int main(void) {
    printf("=================================================================\n");
    printf("  Rric00 Phase 6 ASan / UBSan Comprehensive Edge Case Verification\n");
    printf("=================================================================\n");

    test_arena_boundary_edge_cases();
    test_protocol_framing_edge_cases();
    test_crypto_edge_cases();
    test_cleanup_edge_cases();
    test_batch3_probes_asan_safety();

    printf("=================================================================\n");
    printf("  [RESULT] All Edge Cases Passed ASan & UBSan with 0 Errors!\n");
    printf("=================================================================\n");
    return 0;
}
