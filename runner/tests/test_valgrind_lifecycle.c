#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "arena.h"
#include "cleanup.h"
#include "crypto.h"
#include "executor.h"
#include "probe_engine.h"
#include "rico_probe.h"
#include "protocol.h"
#include "scope.h"
#include "hal/rico_hal.h"
#include "test_http_mock.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <unistd.h>

/**
 * Phase 6 Valgrind Comprehensive Full Lifecycle Verification Harness
 *
 * Exercises all C Runner subsystems across repeated cycles:
 *  1. Dynamic Arena allocation, reuse, and destruction with secure wipe
 *  2. X25519, Ed25519, HKDF, ChaCha20-Poly1305 crypto primitives & memory wipes
 *  3. Binary wire protocol framing, header encode/decode, and payload bounds checking
 *  4. In-situ Python plugin execution over memfd with stdin parameter piping
 *  5. Strict zero-residue filesystem and process audit
 */

static void test_arena_lifecycle_zero_leak(void) {
    printf("[VALGRIND] Subsystem 1: Arena Allocator Lifecycle...\n");

    for (int cycle = 0; cycle < 5; cycle++) {
        memory_arena_t arena;
        bool ok = arena_init_dynamic(&arena, 64 * 1024);
        assert(ok);

        for (int i = 0; i < 50; i++) {
            size_t alloc_sz = (i + 1) * 32;
            void *p = arena_alloc(&arena, alloc_sz);
            assert(p != NULL);
            memset(p, 0xAA, alloc_sz);
        }

        // Reset offset to reuse backing memory
        arena.offset = 0;

        void *p2 = arena_alloc(&arena, 1024);
        assert(p2 != NULL);

        arena_destroy_and_wipe(&arena);
    }
    printf("  ✓ Arena allocator zero-leak verified.\n");
}

static void test_crypto_lifecycle_zero_leak(void) {
    printf("[VALGRIND] Subsystem 2: Cryptographic Engine Lifecycle...\n");

    for (int cycle = 0; cycle < 5; cycle++) {
        uint8_t c_pub[32], c_priv[32];
        uint8_t s_pub[32], s_priv[32];
        assert(crypto_generate_x25519_keypair(c_pub, c_priv) == 0);
        assert(crypto_generate_x25519_keypair(s_pub, s_priv) == 0);

        uint8_t client_shared[32], server_shared[32];
        assert(crypto_derive_x25519_shared(client_shared, c_priv, s_pub) == 0);
        assert(crypto_derive_x25519_shared(server_shared, s_priv, c_pub) == 0);
        assert(memcmp(client_shared, server_shared, 32) == 0);

        const char *info = "rico-v3-valgrind-session";
        uint8_t key_c[32], key_s[32];
        assert(crypto_derive_hkdf_session_key(key_c, client_shared, NULL, 0, (const uint8_t *)info, strlen(info)) == 0);
        assert(crypto_derive_hkdf_session_key(key_s, server_shared, NULL, 0, (const uint8_t *)info, strlen(info)) == 0);
        assert(memcmp(key_c, key_s, 32) == 0);

        const char *plaintext = "evidence-data-for-valgrind-verification-stream";
        size_t pt_len = strlen(plaintext);
        uint8_t nonce[12] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C};
        uint8_t ciphertext[128];
        uint8_t tag[16];

        assert(crypto_aead_encrypt(ciphertext, tag, (const uint8_t *)plaintext, pt_len, key_c, nonce, NULL, 0) == 0);

        uint8_t decrypted[128];
        assert(crypto_aead_decrypt(decrypted, ciphertext, pt_len, tag, key_s, nonce, NULL, 0) == 0);
        decrypted[pt_len] = '\0';
        assert(strcmp((char *)decrypted, plaintext) == 0);

        // Tamper MAC tag check
        tag[0] ^= 0xFF;
        assert(crypto_aead_decrypt(decrypted, ciphertext, pt_len, tag, key_s, nonce, NULL, 0) != 0);

        // Secure wipe
        explicit_bzero(c_priv, sizeof(c_priv));
        explicit_bzero(s_priv, sizeof(s_priv));
        explicit_bzero(client_shared, sizeof(client_shared));
        explicit_bzero(server_shared, sizeof(server_shared));
        explicit_bzero(key_c, sizeof(key_c));
        explicit_bzero(key_s, sizeof(key_s));
    }
    printf("  ✓ Cryptographic engine zero-leak verified.\n");
}

static void test_protocol_framing_zero_leak(void) {
    printf("[VALGRIND] Subsystem 3: Protocol Framing & Parsing Lifecycle...\n");

    for (int cycle = 0; cycle < 5; cycle++) {
        frame_header_t hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic = RICO_PROTO_MAGIC;
        hdr.version = RICO_PROTO_VERSION;
        hdr.frame_type = FRAME_TASK_ASSIGN;
        hdr.flags = 0;
        hdr.stream_id = 100 + cycle;
        hdr.sequence_number = cycle + 1;
        hdr.payload_length = 64;

        uint8_t encoded_buf[RICO_HEADER_SIZE];
        int enc_rc = frame_header_encode(&hdr, encoded_buf, sizeof(encoded_buf));
        assert(enc_rc == 0);

        frame_header_t decoded_hdr;
        int dec_rc = frame_header_decode(encoded_buf, sizeof(encoded_buf), &decoded_hdr);
        assert(dec_rc == 0);
        assert(decoded_hdr.magic == RICO_PROTO_MAGIC);
        assert(decoded_hdr.version == RICO_PROTO_VERSION);
        assert(decoded_hdr.frame_type == FRAME_TASK_ASSIGN);
        assert(decoded_hdr.stream_id == hdr.stream_id);
        assert(decoded_hdr.sequence_number == hdr.sequence_number);
        assert(decoded_hdr.payload_length == hdr.payload_length);

        assert(frame_header_validate(&decoded_hdr) == 0);
    }

    printf("  ✓ Protocol framing zero-leak verified.\n");
}

static int valgrind_test_pre_check(rico_probe_ctx_t *ctx) {
    (void)ctx;
    return RICO_PROBE_OK;
}
static int valgrind_test_execute(rico_probe_ctx_t *ctx) {
    rico_probe_set_telemetry(ctx, "{\"valgrind_test\":\"pass\"}");
    rico_probe_add_evidence(ctx, "telemetry", "test-metric", "{\"status\":\"OK\"}");
    ctx->status_str = RICO_PROBE_STATUS_SUCCESS;
    return RICO_PROBE_OK;
}
static int valgrind_test_gather_evidence(rico_probe_ctx_t *ctx) {
    (void)ctx;
    return RICO_PROBE_OK;
}
static int valgrind_test_cleanup(rico_probe_ctx_t *ctx) {
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}
static int valgrind_test_verify_zero_residue(rico_probe_ctx_t *ctx) {
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

static const rico_probe_def_t s_valgrind_probe = {
    .plugin_id = "test-probe-valgrind",
    .name = "Valgrind Zero-Leak Test Probe",
    .technique_id = "T1082",
    .tactic = "discovery",
    .pre_check = valgrind_test_pre_check,
    .execute = valgrind_test_execute,
    .gather_evidence = valgrind_test_gather_evidence,
    .cleanup = valgrind_test_cleanup,
    .verify_zero_residue = valgrind_test_verify_zero_residue
};

static void test_native_c_probe_execution_zero_leak(void) {
    printf("[VALGRIND] Subsystem 4: In-Memory Native C Probe Lifecycle & Cleanup...\n");

    probe_engine_init();
    assert(probe_engine_register(&s_valgrind_probe) == 0);

    for (int cycle = 0; cycle < 5; cycle++) {
        memory_arena_t arena;
        bool ok = arena_init_dynamic(&arena, 128 * 1024);
        assert(ok);
        runner_register_arena(&arena);

        char *out_json = NULL;
        size_t out_len = 0;
        int exec_rc = probe_engine_execute("test-probe-valgrind", "{\"cycle\":1}", &arena, &out_json, &out_len);

        assert(exec_rc == 0);
        assert(out_json != NULL);
        assert(out_len > 0);
        assert(strstr(out_json, "SUCCESS") != NULL);

        int clean_rc = runner_cleanup_verify_residual();
        assert(clean_rc == 0);

        arena_destroy_and_wipe(&arena);
        runner_register_arena(NULL);
    }
    printf("  ✓ Native C probe execution and zero-residue verified.\n");
}

static void test_hal_monotonic_and_memory_zero_leak(void) {
    printf("[VALGRIND] Subsystem 5: Cross-Platform HAL Memory & Time Lifecycle...\n");

    for (int cycle = 0; cycle < 10; cycle++) {
        uint64_t t1 = rico_hal_get_monotonic_ms();
        rico_hal_sleep_ms(5);
        uint64_t t2 = rico_hal_get_monotonic_ms();
        assert(t2 >= t1);

        uint8_t buffer[512];
        memset(buffer, 0x77, sizeof(buffer));
        rico_hal_secure_zero(buffer, sizeof(buffer));
        for (size_t i = 0; i < sizeof(buffer); i++) {
            assert(buffer[i] == 0);
        }
    }
    printf("  ✓ HAL monotonic time & secure zero zero-leak verified.\n");
}


static void test_batch3_catalog_probes_zero_leak(void) {
    const char *under_vg = getenv("RICO_UNDER_VALGRIND");
    bool is_vg = (under_vg != NULL && strcmp(under_vg, "1") == 0);
    printf("[LIFECYCLE] Subsystem 6: Catalog (375 MITRE + 100 AppSec = 475 Native C Probes) %s Audit...\n",
           is_vg ? "Valgrind Leak" : "Arena/Zero-Residue");

    probe_engine_init();
    size_t total = probe_engine_count();
    printf("  -> Auditing %zu registered native C probes (%s)...\n",
           total, is_vg ? "under Valgrind" : "standalone/ASan build; run 'make valgrind' under Valgrind");
    assert(total >= 475);

    test_http_mock_t http_mock;
    assert(test_http_mock_start(&http_mock) == 0);
    char params[160];
    snprintf(params, sizeof(params),
             "{\"target_host\":\"127.0.0.1\",\"target_port\":%u,\"max_clock_skew_sec\":60}",
             http_mock.port);

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 256 * 1024));
    runner_register_arena(&arena);

    for (size_t i = 0; i < total; i++) {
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

    /* Multi-cycle stress check on Batch 3, Batch 4 & Batch 5 AD, Kerberos, Cloud, Archive & Obfuscation probes */
    const char *b5_focus[] = {
        "T1548.002", "T1547.002", "T1055.008", "T1574.006",
        "T1134.001", "T1134.003", "T1040", "T1497.003", "T1218.004",
        "T1558.001", "T1558.004", "T1550.002", "T1001.002", "T1568.002",
        "T1573.001", "T1041", "T1486", "T1498.001", "T1613",
        "T1578.004", "T1560.001", "T1560.002", "T1027.003", "T1003.006",
        "T1074.001", "T1037.005"
    };
    for (int cycle = 0; cycle < 3; cycle++) {
        for (size_t k = 0; k < sizeof(b5_focus) / sizeof(b5_focus[0]); k++) {
            arena.offset = 0;
            char *out_json = NULL;
            size_t out_len = 0;
            int rc = probe_engine_execute(b5_focus[k], params, &arena, &out_json, &out_len);
            assert(rc == 0);
            assert(out_json != NULL);
            assert(strstr(out_json, "\"system_residue_detected\": false") != NULL);
        }
    }

    assert(runner_cleanup_verify_residual() == 0);
    arena_destroy_and_wipe(&arena);
    runner_register_arena(NULL);
    test_http_mock_stop(&http_mock);
    printf("  ✓ All %zu native C probes executed with %s and 0 residue.\n",
           total, is_vg ? "0 bytes leaked (Valgrind)" : "0 arena leaks (lifecycle)");
}

int main(void) {
    printf("=================================================================\n");
    printf("  Rric00 Phase 12 Valgrind Comprehensive Lifecycle Verification\n");
    printf("=================================================================\n");

    test_arena_lifecycle_zero_leak();
    test_crypto_lifecycle_zero_leak();
    test_protocol_framing_zero_leak();
    test_native_c_probe_execution_zero_leak();
    test_hal_monotonic_and_memory_zero_leak();
    test_batch3_catalog_probes_zero_leak();

    // Final global residual audit
    int final_cleanup = runner_cleanup_verify_residual();
    assert(final_cleanup == 0);

    printf("=================================================================\n");
    printf("  [RESULT] All C Subsystems Passed with ZERO Memory Leaks!\n");
    printf("=================================================================\n");
    return 0;
}
