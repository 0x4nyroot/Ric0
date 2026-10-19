#ifndef RUNNER_CRYPTO_H
#define RUNNER_CRYPTO_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define RICO_X25519_KEY_SIZE    32
#define RICO_ED25519_PUBKEY_SIZE 32
#define RICO_ED25519_PRIVKEY_SIZE 64
#define RICO_ED25519_SIG_SIZE   64
#define RICO_AEAD_KEY_SIZE      32
#define RICO_AEAD_NONCE_SIZE    12
#define RICO_AEAD_TAG_SIZE      16
#define RICO_SHA256_DIGEST_SIZE 32

/*
 * Kriptografik Rastgelelik & Bellek Güvenliği
 */
int crypto_random_bytes(uint8_t *buf, size_t len);
void crypto_secure_wipe(void *sec, size_t len);

/*
 * SHA-256, HMAC-SHA256 ve HKDF-SHA256 (RFC 5869)
 */
void crypto_sha256(uint8_t hash[RICO_SHA256_DIGEST_SIZE], const uint8_t *data, size_t len);

void crypto_hmac_sha256(uint8_t out[RICO_SHA256_DIGEST_SIZE],
                        const uint8_t *key, size_t key_len,
                        const uint8_t *data, size_t data_len);

int crypto_hkdf_sha256(uint8_t *out, size_t out_len,
                       const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *salt, size_t salt_len,
                       const uint8_t *info, size_t info_len);

/*
 * X25519 ECDH Anahtar Değişimi (RFC 7748)
 */
int crypto_generate_x25519_keypair(uint8_t pub[RICO_X25519_KEY_SIZE],
                                   uint8_t priv[RICO_X25519_KEY_SIZE]);

int crypto_derive_x25519_shared(uint8_t shared[RICO_X25519_KEY_SIZE],
                                const uint8_t priv[RICO_X25519_KEY_SIZE],
                                const uint8_t peer_pub[RICO_X25519_KEY_SIZE]);

#define RICO_WIRE_KEY_INFO       "rico-v3-wire-key"
#define RICO_HKDF_INFO_C2S       "rric00-v3-c2s-cipher"
#define RICO_HKDF_INFO_S2C       "rric00-v3-s2c-cipher"

/*
 * Wire Protocol v3 Oturum Anahtarı Türetimi (HKDF-SHA256)
 */
int crypto_derive_hkdf_session_key(uint8_t key_out[RICO_AEAD_KEY_SIZE],
                                   const uint8_t shared[RICO_X25519_KEY_SIZE],
                                   const uint8_t *salt, size_t salt_len,
                                   const uint8_t *info, size_t info_len);

int crypto_derive_directional_session_keys(uint8_t c2s_key[RICO_AEAD_KEY_SIZE],
                                           uint8_t s2c_key[RICO_AEAD_KEY_SIZE],
                                           const uint8_t shared[RICO_X25519_KEY_SIZE],
                                           const uint8_t *salt, size_t salt_len);

/*
 * Ed25519 İmza Doğrulama ve Anahtar Yönetimi (RFC 8032)
 */
int crypto_verify_ed25519(const uint8_t pub[RICO_ED25519_PUBKEY_SIZE],
                          const uint8_t msg_hash[RICO_SHA256_DIGEST_SIZE],
                          const uint8_t sig[RICO_ED25519_SIG_SIZE]);

int crypto_verify_ed25519_msg(const uint8_t pub[RICO_ED25519_PUBKEY_SIZE],
                              const uint8_t *msg, size_t msg_len,
                              const uint8_t sig[RICO_ED25519_SIG_SIZE]);

void crypto_generate_ed25519_keypair(uint8_t pub[RICO_ED25519_PUBKEY_SIZE],
                                     uint8_t priv[RICO_ED25519_PRIVKEY_SIZE],
                                     const uint8_t seed[32]);

void crypto_sign_ed25519(uint8_t sig[RICO_ED25519_SIG_SIZE],
                         const uint8_t priv[RICO_ED25519_PRIVKEY_SIZE],
                         const uint8_t *msg, size_t msg_len);

int crypto_generate_ephemeral_ed25519_keypair(uint8_t pub[RICO_ED25519_PUBKEY_SIZE],
                                              uint8_t priv[RICO_ED25519_PRIVKEY_SIZE]);

void crypto_compute_evidence_attestation_digest(const char *task_id,
                                                uint32_t chunk_seq,
                                                const char *artifact_sha,
                                                uint8_t digest_out[RICO_SHA256_DIGEST_SIZE]);

int crypto_sign_evidence_attestation(uint8_t sig_out[RICO_ED25519_SIG_SIZE],
                                     const uint8_t priv[RICO_ED25519_PRIVKEY_SIZE],
                                     const char *task_id,
                                     uint32_t chunk_seq,
                                     const char *artifact_sha);

int crypto_verify_evidence_attestation(const uint8_t pub[RICO_ED25519_PUBKEY_SIZE],
                                       const uint8_t sig[RICO_ED25519_SIG_SIZE],
                                       const char *task_id,
                                       uint32_t chunk_seq,
                                       const char *artifact_sha);

/*
 * RFC 8439 ChaCha20-Poly1305 AEAD Zırhı
 */
int crypto_aead_encrypt(uint8_t *ciphertext,
                        uint8_t tag[RICO_AEAD_TAG_SIZE],
                        const uint8_t *plaintext, size_t len,
                        const uint8_t key[RICO_AEAD_KEY_SIZE],
                        const uint8_t nonce[RICO_AEAD_NONCE_SIZE],
                        const uint8_t *ad, size_t ad_len);

int crypto_aead_decrypt(uint8_t *plaintext,
                        const uint8_t *ciphertext, size_t len,
                        const uint8_t tag[RICO_AEAD_TAG_SIZE],
                        const uint8_t key[RICO_AEAD_KEY_SIZE],
                        const uint8_t nonce[RICO_AEAD_NONCE_SIZE],
                        const uint8_t *ad, size_t ad_len);

#endif // RUNNER_CRYPTO_H
