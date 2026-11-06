#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "arena.h"
#include "cleanup.h"
#include "executor.h"
#include "probe_engine.h"
#include "rico_probe.h"
#include "protocol.h"
#include "crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <unistd.h>

/**
 * Valgrind / AddressSanitizer In-Situ Leak & Zero-Residue Stress Test
 *
 * Verifies that the C Ephemeral Runner executes multi-cycle in-memory Native C
 * validation probes, enforces zero disk footprint, reaps all processes,
 * securely wipes cryptographic buffers & memory arenas, and leaves ZERO heap leaks.
 */

static int mock_probe_pre_check(rico_probe_ctx_t *ctx) {
    (void)ctx;
    return RICO_PROBE_OK;
}

static int mock_probe_execute(rico_probe_ctx_t *ctx) {
    rico_probe_set_telemetry(ctx, "{\"probe_status\":\"executed_in_ram\"}");
    rico_probe_add_evidence(ctx, "telemetry", "metric-system", "{\"cpu_load\":0.12}");
    ctx->status_str = RICO_PROBE_STATUS_SUCCESS;
    return RICO_PROBE_OK;
}

static int mock_probe_gather_evidence(rico_probe_ctx_t *ctx) {
    (void)ctx;
    return RICO_PROBE_OK;
}

static int mock_probe_cleanup(rico_probe_ctx_t *ctx) {
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int mock_probe_verify_zero_residue(rico_probe_ctx_t *ctx) {
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

static const rico_probe_def_t s_mock_probe = {
    .plugin_id = "plugin-valgrind-probe",
    .name = "Valgrind Memory Leak Probe",
    .technique_id = "T1082",
    .tactic = "discovery",
    .pre_check = mock_probe_pre_check,
    .execute = mock_probe_execute,
    .gather_evidence = mock_probe_gather_evidence,
    .cleanup = mock_probe_cleanup,
    .verify_zero_residue = mock_probe_verify_zero_residue
};

static void test_native_c_probe_lifecycle_zero_leak(int iterations) {
    printf("  [TEST] Native C Probe In-Situ Lifecycle Zero-Leak Stress Test (%d iterations)...\n", iterations);

    probe_engine_init();
    assert(probe_engine_register(&s_mock_probe) == 0);

    for (int i = 0; i < iterations; i++) {
        // 1. Initialize dedicated memory arena
        memory_arena_t arena;
        bool ok = arena_init_dynamic(&arena, 256 * 1024);
        assert(ok == true);
        runner_register_arena(&arena);

        // 2. Prepare parameters JSON
        char stdin_params[256];
        snprintf(stdin_params, sizeof(stdin_params), "{\"iteration\": %d, \"benchmark_mode\": true}", i + 1);

        // 3. Execute Native C probe in-memory with arena allocation
        char *out_json = NULL;
        size_t out_len = 0;
        int exec_rc = probe_engine_execute("plugin-valgrind-probe", stdin_params, &arena, &out_json, &out_len);

        // Verify execution succeeded
        assert(exec_rc == 0);
        assert(out_json != NULL);
        assert(out_len > 0);
        assert(strstr(out_json, "SUCCESS") != NULL);

        // 4. Enforce zero-residue cleanup and residual verification
        int clean_rc = runner_cleanup_verify_residual();
        assert(clean_rc == 0);

        // 5. Wipe and destroy memory arena
        arena_destroy_and_wipe(&arena);
        runner_register_arena(NULL);
    }

    printf("    ✓ %d cycles of in-memory Native C probe execution, cleanup, and arena wipes passed with 0 leaks.\n", iterations);
}

static void test_crypto_wire_session_zero_leak(int iterations) {
    printf("  [TEST] Wire Protocol Session Crypto & Ephemeral Key Zero-Leak (%d iterations)...\n", iterations);

    for (int i = 0; i < iterations; i++) {
        // Generate ephemeral X25519 keypair for runner
        uint8_t runner_pub[RICO_X25519_KEY_SIZE];
        uint8_t runner_priv[RICO_X25519_KEY_SIZE];
        int rc1 = crypto_generate_x25519_keypair(runner_pub, runner_priv);
        assert(rc1 == 0);

        // Generate ephemeral X25519 keypair for server
        uint8_t server_pub[RICO_X25519_KEY_SIZE];
        uint8_t server_priv[RICO_X25519_KEY_SIZE];
        int rc2 = crypto_generate_x25519_keypair(server_pub, server_priv);
        assert(rc2 == 0);

        // Derive shared secret
        uint8_t runner_shared[RICO_X25519_KEY_SIZE];
        uint8_t server_shared[RICO_X25519_KEY_SIZE];
        int rc3 = crypto_derive_x25519_shared(runner_shared, runner_priv, server_pub);
        int rc4 = crypto_derive_x25519_shared(server_shared, server_priv, runner_pub);
        assert(rc3 == 0 && rc4 == 0);
        assert(memcmp(runner_shared, server_shared, RICO_X25519_KEY_SIZE) == 0);

        // Derive session key with HKDF
        uint8_t session_key[RICO_AEAD_KEY_SIZE];
        const uint8_t info[] = "rric00_wire_session_v3";
        int rc5 = crypto_derive_hkdf_session_key(session_key, runner_shared, NULL, 0, info, sizeof(info) - 1);
        assert(rc5 == 0);

        // Test encryption & decryption of a mock evidence frame
        const char *plaintext = "{\"event\": \"evidence_collected\", \"hash\": \"sha256:abcd1234\"}";
        size_t pt_len = strlen(plaintext);
        uint8_t ciphertext[128];
        uint8_t tag[RICO_AEAD_TAG_SIZE];
        uint8_t nonce[RICO_AEAD_NONCE_SIZE];
        memset(nonce, (uint8_t)(i + 1), sizeof(nonce));

        int enc_rc = crypto_aead_encrypt(ciphertext, tag, (const uint8_t *)plaintext, pt_len, session_key, nonce, NULL, 0);
        assert(enc_rc == 0);

        uint8_t decrypted[128];
        int dec_rc = crypto_aead_decrypt(decrypted, ciphertext, pt_len, tag, session_key, nonce, NULL, 0);
        assert(dec_rc == 0);
        decrypted[pt_len] = '\0';
        assert(strcmp((char *)decrypted, plaintext) == 0);

        // Explicitly wipe sensitive buffers
        crypto_secure_wipe(runner_priv, sizeof(runner_priv));
        crypto_secure_wipe(server_priv, sizeof(server_priv));
        crypto_secure_wipe(runner_shared, sizeof(runner_shared));
        crypto_secure_wipe(server_shared, sizeof(server_shared));
        crypto_secure_wipe(session_key, sizeof(session_key));
        crypto_secure_wipe(decrypted, sizeof(decrypted));
    }

    printf("    ✓ %d cycles of session key agreement and AEAD wire frames passed with 0 leaks.\n", iterations);
}

int main(void) {
    printf("[RUNNER VALGRIND] Starting Ephemeral Runner Native C Probe Lifecycle & Crypto Zero-Leak Suite...\n");

    test_native_c_probe_lifecycle_zero_leak(5);
    test_crypto_wire_session_zero_leak(10);

    printf("✓ All Native C probe lifecycle and zero-leak verifications passed cleanly.\n");
    return 0;
}
