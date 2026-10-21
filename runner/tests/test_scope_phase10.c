#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "scope.h"
#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <time.h>

static void test_local_nic_matching(void) {
    printf("  [TEST] Local NIC matching: loopback acceptance and remote mismatch rejection...\n");

    // 1. Valid local IPv4 loopback
    int rc = runner_verify_local_interface_ip("127.0.0.1");
    assert(rc == RICO_SCOPE_OK);

    // 2. Invalid / empty arguments
    assert(runner_verify_local_interface_ip(NULL) == RICO_SCOPE_ERR_INVALID_ARGS);
    assert(runner_verify_local_interface_ip("") == RICO_SCOPE_ERR_INVALID_ARGS);

    // 3. Unassigned remote IPv4 address (RFC 5737 TEST-NET-2)
    rc = runner_verify_local_interface_ip("198.51.100.99");
    assert(rc == RICO_SCOPE_ERR_HOST_MISMATCH);

    // 4. Unassigned documentation IPv6 address (RFC 3849)
    rc = runner_verify_local_interface_ip("2001:db8::dead:beef");
    assert(rc == RICO_SCOPE_ERR_HOST_MISMATCH);

    printf("    ✓ Local NIC matching verified (loopback accepted, remote rejected).\n");
}

static void test_clock_drift_window(void) {
    printf("  [TEST] Clock drift window (±60 seconds) enforcement...\n");

    uint8_t seed[32] = {0x42};
    uint8_t pub[32];
    uint8_t priv[64];
    crypto_generate_ed25519_keypair(pub, priv, seed);

    time_t base_time = 1750000000;
    time_t issued_at = base_time;
    time_t valid_until = base_time + 300;

    char json_buf[512];
    int n = snprintf(json_buf, sizeof(json_buf),
                     "{\"task_id\":\"task-drift-test\",\"scope_id\":\"scope-prod\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-recon\",\"issued_at\":%lld,\"valid_until\":%lld,\"nonce\":\"nonce-drift-01\"}",
                     (long long)issued_at, (long long)valid_until);
    assert(n > 0);
    size_t json_len = (size_t)n;

    uint8_t sig[64];
    crypto_sign_ed25519(sig, priv, (const uint8_t*)json_buf, json_len);

    runner_scope_payload_t payload;

    // A: Local clock is 61 seconds behind token issued_at (skew > 60s) -> TIME_DRIFT
    time_t local_clock_lagging = base_time - 61;
    int rc = runner_scope_verify_and_parse_at_time(
        (const uint8_t*)json_buf, json_len, sig, pub, local_clock_lagging, &payload
    );
    assert(rc == RICO_SCOPE_ERR_TIME_DRIFT);

    // B: Local clock is 30 seconds behind token issued_at (skew <= 60s) -> OK
    time_t local_clock_tolerated = base_time - 30;
    rc = runner_scope_verify_and_parse_at_time(
        (const uint8_t*)json_buf, json_len, sig, pub, local_clock_tolerated, &payload
    );
    assert(rc == RICO_SCOPE_OK);

    // C: Local clock is exactly at issued_at -> OK
    rc = runner_scope_verify_and_parse_at_time(
        (const uint8_t*)json_buf, json_len, sig, pub, base_time, &payload
    );
    assert(rc == RICO_SCOPE_OK);

    // D: Local clock is past valid_until -> EXPIRED
    time_t local_clock_expired = valid_until + 1;
    rc = runner_scope_verify_and_parse_at_time(
        (const uint8_t*)json_buf, json_len, sig, pub, local_clock_expired, &payload
    );
    assert(rc == RICO_SCOPE_ERR_EXPIRED);

    crypto_secure_wipe(priv, sizeof(priv));
    printf("    ✓ Clock drift window strictly verified (lag > 60s rejected, within window allowed).\n");
}

static void test_scope_revocation_list(void) {
    printf("  [TEST] In-memory CRL (Scope Revocation List) lifecycle and killswitch...\n");

    runner_scope_crl_t crl;
    runner_scope_crl_init(&crl);
    assert(crl.count == 0);

    // Check unrevoked task
    assert(runner_scope_crl_is_revoked(&crl, "task-alpha-001") == false);

    // Add task to CRL
    assert(runner_scope_crl_add_revoked(&crl, "task-alpha-001") == 0);
    assert(crl.count == 1);
    assert(runner_scope_crl_is_revoked(&crl, "task-alpha-001") == true);
    assert(runner_scope_crl_is_revoked(&crl, "task-beta-002") == false);

    // Add duplicate (idempotent)
    assert(runner_scope_crl_add_revoked(&crl, "task-alpha-001") == 0);
    assert(crl.count == 1);

    // Test token evaluation with CRL
    uint8_t seed[32] = {0x99};
    uint8_t pub[32];
    uint8_t priv[64];
    crypto_generate_ed25519_keypair(pub, priv, seed);

    time_t now = 1750000000;
    time_t valid_until = now + 600;

    char json_buf[512];
    int n = snprintf(json_buf, sizeof(json_buf),
                     "{\"task_id\":\"task-alpha-001\",\"scope_id\":\"scope-prod\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-recon\",\"issued_at\":%lld,\"valid_until\":%lld,\"nonce\":\"nonce-crl-01\"}",
                     (long long)now, (long long)valid_until);
    assert(n > 0);
    size_t json_len = (size_t)n;

    uint8_t sig[64];
    crypto_sign_ed25519(sig, priv, (const uint8_t*)json_buf, json_len);

    runner_scope_payload_t payload;

    // Revoked task evaluated against CRL -> RICO_SCOPE_ERR_REVOKED
    int rc = runner_scope_verify_and_parse_with_crl(
        (const uint8_t*)json_buf, json_len, sig, pub, now, &crl, &payload
    );
    assert(rc == RICO_SCOPE_ERR_REVOKED);

    // Unrevoked task evaluated against CRL -> RICO_SCOPE_OK
    n = snprintf(json_buf, sizeof(json_buf),
                 "{\"task_id\":\"task-allowed-777\",\"scope_id\":\"scope-prod\",\"target_ip\":\"127.0.0.1\",\"plugin_id\":\"plugin-recon\",\"issued_at\":%lld,\"valid_until\":%lld,\"nonce\":\"nonce-crl-02\"}",
                 (long long)now, (long long)valid_until);
    assert(n > 0);
    json_len = (size_t)n;
    crypto_sign_ed25519(sig, priv, (const uint8_t*)json_buf, json_len);

    rc = runner_scope_verify_and_parse_with_crl(
        (const uint8_t*)json_buf, json_len, sig, pub, now, &crl, &payload
    );
    assert(rc == RICO_SCOPE_OK);
    assert(strcmp(payload.task_id, "task-allowed-777") == 0);

    // Clear CRL
    runner_scope_crl_clear(&crl);
    assert(crl.count == 0);
    assert(runner_scope_crl_is_revoked(&crl, "task-alpha-001") == false);

    crypto_secure_wipe(priv, sizeof(priv));
    printf("    ✓ In-memory CRL successfully verified (revoked token blocked with -8, memory wiped cleanly).\n");
}

int main(void) {
    printf("[RUNNER TEST] Running Phase 10 Scope Security Suite (NIC, Drift & CRL)...\n");
    test_local_nic_matching();
    test_clock_drift_window();
    test_scope_revocation_list();
    printf("  ✓ All Phase 10 scope security tests passed successfully.\n");
    return 0;
}
