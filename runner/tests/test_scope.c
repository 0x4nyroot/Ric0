#include "scope.h"
#include "crypto.h"
#include "arena.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <time.h>

static void test_scope_valid_token(void) {
    printf("  [TEST] Valid signed scope token verification...\n");

    uint8_t seed[32] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
    };
    uint8_t master_pub[RICO_ED25519_PUBKEY_SIZE];
    uint8_t master_priv[RICO_ED25519_PRIVKEY_SIZE];
    crypto_generate_ed25519_keypair(master_pub, master_priv, seed);

    time_t now = time(NULL);
    time_t issued_at = now;
    time_t valid_until = now + 300; // valid for 5 minutes

    char json_buf[512];
    int n = snprintf(json_buf, sizeof(json_buf),
                     "{\"task_id\":\"task-prod-01\",\"scope_id\":\"scope-vlan-40\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-recon\",\"issued_at\":%lld,\"valid_until\":%lld,\"nonce\":\"a1b2c3d4e5f60718\"}",
                     (long long)issued_at, (long long)valid_until);
    assert(n > 0 && (size_t)n < sizeof(json_buf));
    size_t json_len = (size_t)n;

    uint8_t sig[RICO_ED25519_SIG_SIZE];
    crypto_sign_ed25519(sig, master_priv, (const uint8_t*)json_buf, json_len);

    runner_scope_payload_t payload;
    int res = runner_scope_verify_and_parse((const uint8_t*)json_buf, json_len, sig, master_pub, &payload);
    assert(res == RICO_SCOPE_OK);

    assert(strcmp(payload.task_id, "task-prod-01") == 0);
    assert(strcmp(payload.scope_id, "scope-vlan-40") == 0);
    assert(strcmp(payload.target_ip, "127.0.0.1") == 0);
    assert(strcmp(payload.plugin_id, "plugin-recon") == 0);
    assert(payload.issued_at == (int64_t)issued_at);
    assert(payload.valid_until == (int64_t)valid_until);
    assert(strcmp(payload.nonce, "a1b2c3d4e5f60718") == 0);

    crypto_secure_wipe(master_priv, sizeof(master_priv));
    printf("    ✓ Valid scope token verified successfully.\n");
}

static void test_scope_tamper_rejection(void) {
    printf("  [TEST] Tampered JSON and signature rejection (fail-closed)...\n");

    uint8_t seed[32] = {0x42};
    uint8_t master_pub[32];
    uint8_t master_priv[64];
    crypto_generate_ed25519_keypair(master_pub, master_priv, seed);

    char json_buf[512];
    time_t valid_until = time(NULL) + 600;
    int n = snprintf(json_buf, sizeof(json_buf),
                     "{\"task_id\":\"task-002\",\"scope_id\":\"scope-01\",\"target_ip\":\"10.10.1.5\",\"plugin_id\":\"p1\",\"valid_until\":%lld,\"nonce\":\"abc\"}",
                     (long long)valid_until);
    size_t json_len = (size_t)n;

    uint8_t sig[64];
    crypto_sign_ed25519(sig, master_priv, (const uint8_t*)json_buf, json_len);

    // 1. Tamper single byte of JSON payload
    char tampered_json[512];
    memcpy(tampered_json, json_buf, json_len + 1);
    tampered_json[15] ^= 0x01;

    runner_scope_payload_t payload;
    assert(runner_scope_verify_and_parse((const uint8_t*)tampered_json, json_len, sig, master_pub, &payload) == RICO_SCOPE_ERR_SIG_FAIL);

    // 2. Tamper single bit of signature
    uint8_t tampered_sig[64];
    memcpy(tampered_sig, sig, 64);
    tampered_sig[0] ^= 0x01;
    assert(runner_scope_verify_and_parse((const uint8_t*)json_buf, json_len, tampered_sig, master_pub, &payload) == RICO_SCOPE_ERR_SIG_FAIL);

    // 3. Null argument checks
    assert(runner_scope_verify_and_parse(NULL, json_len, sig, master_pub, &payload) == RICO_SCOPE_ERR_INVALID_ARGS);
    assert(runner_scope_verify_and_parse((const uint8_t*)json_buf, 0, sig, master_pub, &payload) == RICO_SCOPE_ERR_INVALID_ARGS);
    assert(runner_scope_verify_and_parse((const uint8_t*)json_buf, json_len, NULL, master_pub, &payload) == RICO_SCOPE_ERR_INVALID_ARGS);
    assert(runner_scope_verify_and_parse((const uint8_t*)json_buf, json_len, sig, NULL, &payload) == RICO_SCOPE_ERR_INVALID_ARGS);

    crypto_secure_wipe(master_priv, sizeof(master_priv));
    printf("    ✓ Fail-closed tamper rejection strictly verified.\n");
}

static void test_scope_wrong_pubkey_rejection(void) {
    printf("  [TEST] Wrong public key rejection...\n");

    uint8_t seedA[32] = {0x01};
    uint8_t pubA[32], privA[64];
    crypto_generate_ed25519_keypair(pubA, privA, seedA);

    uint8_t seedB[32] = {0x02};
    uint8_t pubB[32], privB[64];
    crypto_generate_ed25519_keypair(pubB, privB, seedB);

    char json_buf[512];
    time_t valid_until = time(NULL) + 600;
    int n = snprintf(json_buf, sizeof(json_buf),
                     "{\"task_id\":\"task-003\",\"scope_id\":\"scope-01\",\"target_ip\":\"10.10.1.5\",\"plugin_id\":\"p1\",\"valid_until\":%lld,\"nonce\":\"abc\"}",
                     (long long)valid_until);
    size_t json_len = (size_t)n;

    uint8_t sig[64];
    crypto_sign_ed25519(sig, privA, (const uint8_t*)json_buf, json_len);

    runner_scope_payload_t payload;
    // Verifying with pubB must fail
    assert(runner_scope_verify_and_parse((const uint8_t*)json_buf, json_len, sig, pubB, &payload) == RICO_SCOPE_ERR_SIG_FAIL);

    crypto_secure_wipe(privA, sizeof(privA));
    crypto_secure_wipe(privB, sizeof(privB));
    printf("    ✓ Key isolation verified.\n");
}

static void test_scope_expiry_rejection(void) {
    printf("  [TEST] Expired token rejection...\n");

    uint8_t seed[32] = {0x55};
    uint8_t pub[32], priv[64];
    crypto_generate_ed25519_keypair(pub, priv, seed);

    time_t now = time(NULL);
    time_t past_time = now - 100; // expired 100s ago

    char json_buf[512];
    int n = snprintf(json_buf, sizeof(json_buf),
                     "{\"task_id\":\"task-exp\",\"scope_id\":\"scope-01\",\"target_ip\":\"10.0.0.1\",\"plugin_id\":\"p1\",\"valid_until\":%lld,\"nonce\":\"exp1\"}",
                     (long long)past_time);
    size_t json_len = (size_t)n;

    uint8_t sig[64];
    crypto_sign_ed25519(sig, priv, (const uint8_t*)json_buf, json_len);

    runner_scope_payload_t payload;
    assert(runner_scope_verify_and_parse((const uint8_t*)json_buf, json_len, sig, pub, &payload) == RICO_SCOPE_ERR_EXPIRED);

    // Also test with explicit reference time
    time_t future_check = now + 1000;
    time_t valid_time = now + 500;
    n = snprintf(json_buf, sizeof(json_buf),
                 "{\"task_id\":\"task-exp2\",\"scope_id\":\"scope-01\",\"target_ip\":\"10.0.0.1\",\"plugin_id\":\"p1\",\"valid_until\":%lld,\"nonce\":\"exp2\"}",
                 (long long)valid_time);
    json_len = (size_t)n;
    crypto_sign_ed25519(sig, priv, (const uint8_t*)json_buf, json_len);

    assert(runner_scope_verify_and_parse_at_time((const uint8_t*)json_buf, json_len, sig, pub, future_check, &payload) == RICO_SCOPE_ERR_EXPIRED);

    crypto_secure_wipe(priv, sizeof(priv));
    printf("    ✓ Expired tokens correctly rejected.\n");
}

static void test_scope_clock_drift_and_nic(void) {
    printf("  [TEST] Clock drift window and local NIC matching...\n");

    uint8_t seed[32] = {0x77};
    uint8_t pub[32];
    uint8_t priv[64];
    crypto_generate_ed25519_keypair(pub, priv, seed);

    time_t base_time = 1700000000;
    time_t issued_at = base_time;
    time_t valid_until = base_time + 3600;

    // 1. Token from the future (> 60s ahead of local clock)
    char json_buf[512];
    int n = snprintf(json_buf, sizeof(json_buf),
                     "{\"task_id\":\"task-drift\",\"scope_id\":\"sc-1\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"p1\",\"issued_at\":%lld,\"valid_until\":%lld,\"nonce\":\"n1\"}",
                     (long long)issued_at, (long long)valid_until);
    assert(n > 0);
    size_t json_len = (size_t)n;

    uint8_t sig[64];
    crypto_sign_ed25519(sig, priv, (const uint8_t*)json_buf, json_len);

    runner_scope_payload_t payload;
    // Current time is base_time - 61 (61s before issued_at -> drift error)
    time_t skewed_past = base_time - 61;
    assert(runner_scope_verify_and_parse_at_time((const uint8_t*)json_buf, json_len, sig, pub, skewed_past, &payload) == RICO_SCOPE_ERR_TIME_DRIFT);

    // Current time is base_time - 30 (within 60s drift window -> valid)
    time_t tolerated_past = base_time - 30;
    assert(runner_scope_verify_and_parse_at_time((const uint8_t*)json_buf, json_len, sig, pub, tolerated_past, &payload) == RICO_SCOPE_OK);

    // 2. Token with unassigned non-local host IP
    n = snprintf(json_buf, sizeof(json_buf),
                 "{\"task_id\":\"task-mismatch\",\"scope_id\":\"sc-1\",\"target_ip\":\"198.51.100.99\",\"plugin_id\":\"p1\",\"issued_at\":%lld,\"valid_until\":%lld,\"nonce\":\"n2\"}",
                 (long long)issued_at, (long long)valid_until);
    assert(n > 0);
    json_len = (size_t)n;
    crypto_sign_ed25519(sig, priv, (const uint8_t*)json_buf, json_len);

    assert(runner_scope_verify_and_parse_at_time((const uint8_t*)json_buf, json_len, sig, pub, base_time, &payload) == RICO_SCOPE_ERR_HOST_MISMATCH);

    crypto_secure_wipe(priv, sizeof(priv));
    printf("    ✓ Clock drift window (±60s) and local NIC host mismatch strictly enforced.\n");
}

static void test_scope_arena_and_malformed(void) {
    printf("  [TEST] Malformed JSON & Memory Arena integration...\n");

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 65536) == true);

    uint8_t seed[32] = {0x99};
    uint8_t pub[32], priv[64];
    crypto_generate_ed25519_keypair(pub, priv, seed);

    // Malformed JSON missing target_ip
    const char *malformed = "{\"task_id\":\"task-missing\",\"scope_id\":\"s1\",\"plugin_id\":\"p1\",\"valid_until\":9999999999}";
    size_t m_len = strlen(malformed);
    uint8_t sig[64];
    crypto_sign_ed25519(sig, priv, (const uint8_t*)malformed, m_len);

    runner_scope_payload_t payload;
    assert(runner_scope_verify_and_parse((const uint8_t*)malformed, m_len, sig, pub, &payload) == RICO_SCOPE_ERR_MALFORMED);

    // Allocate in arena
    uint8_t *arena_buf = (uint8_t *)arena_alloc(&arena, m_len + 1);
    assert(arena_buf != NULL);
    memcpy(arena_buf, malformed, m_len + 1);

    assert(runner_scope_verify_and_parse(arena_buf, m_len, sig, pub, &payload) == RICO_SCOPE_ERR_MALFORMED);

    arena_destroy_and_wipe(&arena);
    crypto_secure_wipe(priv, sizeof(priv));
    printf("    ✓ Malformed JSON rejected and arena memory clean.\n");
}

static void test_scope_bundle_sha256(void) {
    printf("  [TEST] Scope token with bundle_sha256 integrity binding...\n");

    uint8_t seed[32] = {0x07, 0x08, 0x09, 0x0a};
    uint8_t pub[32];
    uint8_t priv[64];
    crypto_generate_ed25519_keypair(pub, priv, seed);

    time_t valid_until = time(NULL) + 300;
    const char *expected_bsha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    char json_buf[512];
    int n = snprintf(json_buf, sizeof(json_buf),
                     "{\"task_id\":\"task-bundle-01\",\"scope_id\":\"scope-bundle\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-t1082\",\"valid_until\":%lld,\"nonce\":\"n1\",\"bundle_sha256\":\"%s\"}",
                     (long long)valid_until, expected_bsha);
    assert(n > 0);
    size_t json_len = (size_t)n;

    uint8_t sig[64];
    crypto_sign_ed25519(sig, priv, (const uint8_t*)json_buf, json_len);

    runner_scope_payload_t payload;
    int res = runner_scope_verify_and_parse((const uint8_t*)json_buf, json_len, sig, pub, &payload);
    assert(res == RICO_SCOPE_OK);
    assert(strcmp(payload.bundle_sha256, expected_bsha) == 0);

    crypto_secure_wipe(priv, sizeof(priv));
    printf("    ✓ Scope token bundle_sha256 parsed and verified.\n");
}

int main(void) {
    printf("[RUNNER TEST] Running C Scope Token Verification Tests...\n");
    test_scope_valid_token();
    test_scope_bundle_sha256();
    test_scope_tamper_rejection();
    test_scope_wrong_pubkey_rejection();
    test_scope_expiry_rejection();
    test_scope_clock_drift_and_nic();
    test_scope_arena_and_malformed();
    printf("  ✓ All C runner scope token tests passed successfully.\n");
    return 0;
}
