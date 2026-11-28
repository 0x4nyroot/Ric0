#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "scope.h"
#include "crypto.h"
#include "cleanup.h"
#include "arena.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <time.h>

static void test_tampered_token_rejection(void) {
    printf("  [TEST] Tampered scope token & forged signature rejection...\n");

    uint8_t seed[32] = {0xAA};
    uint8_t pub[32];
    uint8_t priv[64];
    crypto_generate_ed25519_keypair(pub, priv, seed);

    time_t now = 1750000000;
    time_t valid_until = now + 300;

    char valid_json[512];
    int n = snprintf(valid_json, sizeof(valid_json),
                     "{\"task_id\":\"task-tamper-01\",\"scope_id\":\"scope-prod\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-audit\",\"issued_at\":%lld,\"valid_until\":%lld,\"nonce\":\"nonce-t-01\"}",
                     (long long)now, (long long)valid_until);
    assert(n > 0);
    size_t valid_len = (size_t)n;

    uint8_t sig[64];
    crypto_sign_ed25519(sig, priv, (const uint8_t*)valid_json, valid_len);

    runner_scope_payload_t payload;

    // 1. Bit-flip in signature
    uint8_t corrupt_sig[64];
    memcpy(corrupt_sig, sig, 64);
    corrupt_sig[0] ^= 0x01;
    int rc = runner_scope_verify_and_parse_at_time((const uint8_t*)valid_json, valid_len, corrupt_sig, pub, now, &payload);
    assert(rc == RICO_SCOPE_ERR_SIG_FAIL);

    // 2. Modified payload content with original signature
    char tampered_json[512];
    int tn = snprintf(tampered_json, sizeof(tampered_json),
                      "{\"task_id\":\"task-tamper-01\",\"scope_id\":\"scope-HACK\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-audit\",\"issued_at\":%lld,\"valid_until\":%lld,\"nonce\":\"nonce-t-01\"}",
                      (long long)now, (long long)valid_until);
    assert(tn > 0);
    rc = runner_scope_verify_and_parse_at_time((const uint8_t*)tampered_json, (size_t)tn, sig, pub, now, &payload);
    assert(rc == RICO_SCOPE_ERR_SIG_FAIL);

    // 3. Malformed JSON with valid signature
    char malformed_json[] = "{not a valid json string";
    uint8_t malformed_sig[64];
    crypto_sign_ed25519(malformed_sig, priv, (const uint8_t*)malformed_json, strlen(malformed_json));
    rc = runner_scope_verify_and_parse_at_time((const uint8_t*)malformed_json, strlen(malformed_json), malformed_sig, pub, now, &payload);
    assert(rc == RICO_SCOPE_ERR_MALFORMED);

    crypto_secure_wipe(priv, sizeof(priv));
    printf("    ✓ Tampered tokens and invalid signatures fail-closed verified.\n");
}

static void test_host_nic_mismatch_rejection(void) {
    printf("  [TEST] Remote Host NIC mismatch fail-closed rejection (-6)...\n");

    uint8_t seed[32] = {0xBB};
    uint8_t pub[32];
    uint8_t priv[64];
    crypto_generate_ed25519_keypair(pub, priv, seed);

    time_t now = 1750000000;
    time_t valid_until = now + 300;

    // A. Unassigned target IP (RFC 5737 TEST-NET-1: 192.0.2.1)
    char mismatch_json[512];
    int n = snprintf(mismatch_json, sizeof(mismatch_json),
                     "{\"task_id\":\"task-mismatch-01\",\"scope_id\":\"scope-prod\",\"target_ip\":\"192.0.2.1\",\"plugin_id\":\"plugin-recon\",\"issued_at\":%lld,\"valid_until\":%lld,\"nonce\":\"nonce-m-01\"}",
                     (long long)now, (long long)valid_until);
    assert(n > 0);
    size_t mismatch_len = (size_t)n;

    uint8_t sig[64];
    crypto_sign_ed25519(sig, priv, (const uint8_t*)mismatch_json, mismatch_len);

    runner_scope_payload_t payload;
    runner_scope_crl_t crl;
    runner_scope_crl_init(&crl);

    // Must return RICO_SCOPE_ERR_HOST_MISMATCH (-6)
    int rc = runner_scope_verify_and_parse_with_crl(
        (const uint8_t*)mismatch_json, mismatch_len, sig, pub, now, &crl, &payload
    );
    assert(rc == RICO_SCOPE_ERR_HOST_MISMATCH);

    // B. Matching local interface (127.0.0.1)
    char match_json[512];
    n = snprintf(match_json, sizeof(match_json),
                 "{\"task_id\":\"task-match-01\",\"scope_id\":\"scope-prod\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-recon\",\"issued_at\":%lld,\"valid_until\":%lld,\"nonce\":\"nonce-m-02\"}",
                 (long long)now, (long long)valid_until);
    assert(n > 0);
    size_t match_len = (size_t)n;

    crypto_sign_ed25519(sig, priv, (const uint8_t*)match_json, match_len);
    rc = runner_scope_verify_and_parse_with_crl(
        (const uint8_t*)match_json, match_len, sig, pub, now, &crl, &payload
    );
    assert(rc == RICO_SCOPE_OK);
    assert(strcmp(payload.target_ip, "127.0.0.1") == 0);

    crypto_secure_wipe(priv, sizeof(priv));
    runner_scope_crl_clear(&crl);
    printf("    ✓ Local interface matching enforced (mismatch rejected with -6, local accepted).\n");
}

static void test_in_band_revocation_crl_rejection(void) {
    printf("  [TEST] In-band CRL scope revocation rejection (-8)...\n");

    uint8_t seed[32] = {0xCC};
    uint8_t pub[32];
    uint8_t priv[64];
    crypto_generate_ed25519_keypair(pub, priv, seed);

    time_t now = 1750000000;
    time_t valid_until = now + 300;

    const char *task_id = "task-revocation-killswitch-01";
    char token_json[512];
    int n = snprintf(token_json, sizeof(token_json),
                     "{\"task_id\":\"%s\",\"scope_id\":\"scope-prod\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-t1082\",\"issued_at\":%lld,\"valid_until\":%lld,\"nonce\":\"nonce-r-01\"}",
                     task_id, (long long)now, (long long)valid_until);
    assert(n > 0);
    size_t token_len = (size_t)n;

    uint8_t sig[64];
    crypto_sign_ed25519(sig, priv, (const uint8_t*)token_json, token_len);

    runner_scope_payload_t payload;
    runner_scope_crl_t crl;
    runner_scope_crl_init(&crl);

    // 1. Before revocation: token is strictly valid
    int rc = runner_scope_verify_and_parse_with_crl(
        (const uint8_t*)token_json, token_len, sig, pub, now, &crl, &payload
    );
    assert(rc == RICO_SCOPE_OK);

    // 2. In-band revocation arrives: task_id added to CRL
    assert(runner_scope_crl_add_revoked(&crl, task_id) == 0);
    assert(runner_scope_crl_is_revoked(&crl, task_id) == true);

    // 3. After revocation: token evaluation returns RICO_SCOPE_ERR_REVOKED (-8)
    rc = runner_scope_verify_and_parse_with_crl(
        (const uint8_t*)token_json, token_len, sig, pub, now, &crl, &payload
    );
    assert(rc == RICO_SCOPE_ERR_REVOKED);

    runner_scope_crl_clear(&crl);
    crypto_secure_wipe(priv, sizeof(priv));
    printf("    ✓ Scope token revoked in CRL immediately rejected with code -8.\n");
}

static void test_zero_residue_and_memory_cleanliness(void) {
    printf("  [TEST] Zero-residue and memory arena cleanliness verification...\n");

    uint8_t arena_buffer[4096];
    memory_arena_t arena;
    arena_init_static(&arena, arena_buffer, sizeof(arena_buffer));
    runner_register_arena(&arena);

    void *ptr = arena_alloc(&arena, 512);
    assert(ptr != NULL);
    memset(ptr, 0x5A, 512);

    // Verify residual files check
    int residual = runner_cleanup_verify_residual();
    assert(residual == 0);

    // Wipe arena
    arena_destroy_and_wipe(&arena);
    for (size_t i = 0; i < sizeof(arena_buffer); i++) {
        assert(arena_buffer[i] == 0);
    }

    printf("    ✓ Zero-residue and arena zero-leak strictly verified.\n");
}

static void test_dual_tier_controlled_mutation_claims(void) {
    printf("  [TEST] Dual-tier allow_controlled_mutation & canary prefix parsing...\n");

    uint8_t seed[32] = {0xDD};
    uint8_t pub[32];
    uint8_t priv[64];
    crypto_generate_ed25519_keypair(pub, priv, seed);

    time_t now = 1750000000;
    time_t valid_until = now + 300;

    char mut_json[512];
    int n = snprintf(mut_json, sizeof(mut_json),
                     "{\"task_id\":\"task-mut-01\",\"scope_id\":\"scope-lab\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"weblogic_001\",\"issued_at\":%lld,\"valid_until\":%lld,\"nonce\":\"nonce-mut\",\"allow_controlled_mutation\":true,\"allowed_canary_prefix\":\"rico-canary-\"}",
                     (long long)now, (long long)valid_until);
    assert(n > 0);

    uint8_t sig[64];
    crypto_sign_ed25519(sig, priv, (const uint8_t *)mut_json, (size_t)n);

    runner_scope_payload_t payload;
    int rc = runner_scope_verify_and_parse_at_time((const uint8_t *)mut_json, (size_t)n, sig, pub, now, &payload);
    assert(rc == RICO_SCOPE_OK);
    assert(payload.allow_controlled_mutation == true);
    assert(strcmp(payload.allowed_canary_prefix, "rico-canary-") == 0);

    crypto_secure_wipe(priv, sizeof(priv));
    printf("    ✓ Dual-tier mutation scope claims verified cleanly.\n");
}

int main(void) {
    printf("=================================================================\n");
    printf("  Rric00 Phase 10: Runner Scope Security & Revocation Suite\n");
    printf("=================================================================\n");

    test_tampered_token_rejection();
    test_host_nic_mismatch_rejection();
    test_in_band_revocation_crl_rejection();
    test_zero_residue_and_memory_cleanliness();
    test_dual_tier_controlled_mutation_claims();

    printf("=================================================================\n");
    printf("  [RESULT] All Phase 10 Runner Security Checks Passed (Zero Leaks)\n");
    printf("=================================================================\n");
    return 0;
}
