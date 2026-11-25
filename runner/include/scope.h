#ifndef RUNNER_SCOPE_H
#define RUNNER_SCOPE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <time.h>
#include "crypto.h"

#define RICO_SCOPE_MAX_ID_LEN 128
#define RICO_SCOPE_MAX_IP_LEN 64
#define RICO_SCOPE_NONCE_LEN  64
#define RICO_SCOPE_CRL_MAX_ENTRIES 256

// Scope evaluation result codes
#define RICO_SCOPE_OK                0
#define RICO_SCOPE_ERR_INVALID_ARGS -1
#define RICO_SCOPE_ERR_SIG_FAIL     -2
#define RICO_SCOPE_ERR_EXPIRED      -3
#define RICO_SCOPE_ERR_MALFORMED    -4
#define RICO_SCOPE_ERR_TIME_DRIFT   -5
#define RICO_SCOPE_ERR_HOST_MISMATCH -6
#define RICO_SCOPE_ERR_PORT_FORBIDDEN -7
#define RICO_SCOPE_ERR_REVOKED      -8
#define RICO_SCOPE_ERR_MUTATION_DENIED -9

// Structured scope token payload representation in C
typedef struct {
    char task_id[RICO_SCOPE_MAX_ID_LEN];
    char scope_id[RICO_SCOPE_MAX_ID_LEN];
    char target_ip[RICO_SCOPE_MAX_IP_LEN];
    char plugin_id[RICO_SCOPE_MAX_ID_LEN];
    int64_t issued_at;
    int64_t valid_until;
    char nonce[RICO_SCOPE_NONCE_LEN];
    char bundle_sha256[65];
    bool allow_controlled_mutation;
    char allowed_canary_prefix[64];
} runner_scope_payload_t;

/**
 * Verifies Ed25519 signature over raw_json and parses the claims into out_payload,
 * checking valid_until against current system time (fail-closed).
 *
 * @param raw_json Pointer to canonical JSON bytes that was signed.
 * @param json_len Length of raw_json in bytes.
 * @param sig 64-byte Ed25519 signature.
 * @param master_pubkey 32-byte Ed25519 Control Plane master public key.
 * @param out_payload Destination struct for extracted claims (may be NULL if caller only cares about validity).
 * @return 0 on success (RICO_SCOPE_OK), negative error code on any failure.
 */
int runner_scope_verify_and_parse(
    const uint8_t *raw_json,
    size_t json_len,
    const uint8_t sig[RICO_ED25519_SIG_SIZE],
    const uint8_t master_pubkey[RICO_ED25519_PUBKEY_SIZE],
    runner_scope_payload_t *out_payload
);

/**
 * Same as runner_scope_verify_and_parse, but allows specifying reference time explicitly
 * for deterministic unit testing.
 */
int runner_scope_verify_and_parse_at_time(
    const uint8_t *raw_json,
    size_t json_len,
    const uint8_t sig[RICO_ED25519_SIG_SIZE],
    const uint8_t master_pubkey[RICO_ED25519_PUBKEY_SIZE],
    time_t current_time,
    runner_scope_payload_t *out_payload
);

const char *runner_find_json_key(const char *json, size_t len, const char *key);
int runner_extract_json_string(const char *val_start, const char *json_end, char *out_buf, size_t max_len);
int runner_extract_json_int64(const char *val_start, const char *json_end, int64_t *out_val);
int runner_extract_json_bool(const char *val_start, const char *json_end, bool *out_val);

/**
 * Verifies that target_ip matches at least one active local network interface (NIC)
 * on the host system (fail-closed).
 *
 * @param target_ip IPv4 or IPv6 string to verify.
 * @return RICO_SCOPE_OK (0) if target_ip is assigned to an active local interface,
 *         RICO_SCOPE_ERR_HOST_MISMATCH (-6) if not matched, or RICO_SCOPE_ERR_INVALID_ARGS (-1).
 */
int runner_verify_local_interface_ip(const char *target_ip);

// In-Memory Scope Revocation List (CRL) tracking revoked task IDs
typedef struct {
    char task_ids[RICO_SCOPE_CRL_MAX_ENTRIES][RICO_SCOPE_MAX_ID_LEN];
    size_t count;
} runner_scope_crl_t;

void runner_scope_crl_init(runner_scope_crl_t *crl);
int runner_scope_crl_add_revoked(runner_scope_crl_t *crl, const char *task_id);
bool runner_scope_crl_is_revoked(const runner_scope_crl_t *crl, const char *task_id);
void runner_scope_crl_clear(runner_scope_crl_t *crl);

/**
 * Verifies scope token and ensures task_id has not been revoked in the local CRL.
 */
int runner_scope_verify_and_parse_with_crl(
    const uint8_t *raw_json,
    size_t json_len,
    const uint8_t sig[RICO_ED25519_SIG_SIZE],
    const uint8_t master_pubkey[RICO_ED25519_PUBKEY_SIZE],
    time_t current_time,
    const runner_scope_crl_t *crl,
    runner_scope_payload_t *out_payload
);

#endif // RUNNER_SCOPE_H
