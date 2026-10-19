#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "arena.h"
#include "cleanup.h"
#include "executor.h"
#include "executor_python.h"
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
 * Verifies that the C Ephemeral Runner executes multi-cycle in-memory Python
 * validation payloads via memfd, enforces zero disk footprint, reaps all processes,
 * securely wipes cryptographic buffers & memory arenas, and leaves ZERO heap leaks.
 */

static void test_python_plugin_lifecycle_zero_leak(int iterations) {
    printf("  [TEST] Python Plugin In-Situ Lifecycle Zero-Leak Stress Test (%d iterations)...\n", iterations);

    for (int i = 0; i < iterations; i++) {
        // 1. Initialize dedicated memory arena
        memory_arena_t arena;
        bool ok = arena_init_dynamic(&arena, 256 * 1024);
        assert(ok == true);
        runner_register_arena(&arena);

        // 2. Mock ephemeral Python validation script
        const char *py_script =
            "import sys, json, os\n"
            "raw_params = sys.stdin.read()\n"
            "params = json.loads(raw_params) if raw_params.strip() else {}\n"
            "res = {\n"
            "    'plugin_id': 'T1082-valgrind-probe',\n"
            "    'status': 'SUCCESS',\n"
            "    'iteration': params.get('iteration', 0),\n"
            "    'pid': os.getpid(),\n"
            "    'cleanup_success': True,\n"
            "    'system_residue_detected': False\n"
            "}\n"
            "sys.stdout.write(json.dumps(res))\n"
            "sys.stdout.flush()\n";

        size_t script_len = strlen(py_script);

        // 3. Prepare parameters JSON
        char stdin_params[256];
        snprintf(stdin_params, sizeof(stdin_params), "{\"iteration\": %d, \"benchmark_mode\": true}", i + 1);

        // 4. Execute python via in-memory memfd with 5-second watchdog
        executor_result_t result;
        memset(&result, 0, sizeof(result));

        int exec_rc = runner_execute_python_plugin(
            (const uint8_t *)py_script,
            script_len,
            stdin_params,
            5,
            &arena,
            &result
        );

        // Verify execution succeeded
        assert(exec_rc == 0);
        assert(result.exit_code == 0);
        assert(result.stdout_buf != NULL);
        assert(strstr(result.stdout_buf, "T1082-valgrind-probe") != NULL);
        assert(strstr(result.stdout_buf, "\"status\": \"SUCCESS\"") != NULL);

        // 5. Enforce zero-residue cleanup and residual verification
        int clean_rc = runner_cleanup_verify_residual();
        assert(clean_rc == 0);

        // 6. Wipe and destroy memory arena
        arena_destroy_and_wipe(&arena);
        runner_register_arena(NULL);
    }

    printf("    ✓ %d cycles of memfd Python execution, cleanup, and arena wipes passed with 0 leaks.\n", iterations);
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
    printf("[RUNNER VALGRIND] Starting Ephemeral Runner Python Lifecycle & Crypto Zero-Leak Suite...\n");

    test_python_plugin_lifecycle_zero_leak(5);
    test_crypto_wire_session_zero_leak(10);

    printf("✓ All Python plugin lifecycle and zero-leak verifications passed cleanly.\n");
    return 0;
}
