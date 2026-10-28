#include "crypto.h"
#include "crypto/monocypher.h"
#include "crypto/monocypher-ed25519.h"

#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>
#else
#include <unistd.h>
#include <fcntl.h>
#include <sys/random.h>
#endif

/* ============================================================================
 * Kriptografik Rastgelelik ve Bellek Temizliği
 * ============================================================================ */

int crypto_random_bytes(uint8_t *buf, size_t len) {
    if (!buf || len == 0) return -1;

#if defined(_WIN32)
    HCRYPTPROV hProv = 0;
    if (!CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
        return -1;
    }
    BOOL ok = CryptGenRandom(hProv, (DWORD)len, (BYTE *)buf);
    CryptReleaseContext(hProv, 0);
    return ok ? 0 : -1;
#else
    size_t total = 0;
    while (total < len) {
        ssize_t ret = getrandom(buf + total, len - total, 0);
        if (ret > 0) {
            total += (size_t)ret;
        } else {
            // Fallback: /dev/urandom
            int fd = open("/dev/urandom", O_RDONLY);
            if (fd < 0) return -1;
            while (total < len) {
                ssize_t r = read(fd, buf + total, len - total);
                if (r <= 0) {
                    close(fd);
                    return -1;
                }
                total += (size_t)r;
            }
            close(fd);
            return 0;
        }
    }
    return 0;
#endif
}

void crypto_secure_wipe(void *sec, size_t len) {
    if (sec && len > 0) {
        crypto_wipe(sec, len);
    }
}

/* ============================================================================
 * SHA-256 (FIPS 180-4) Saf C İmplementasyonu
 * ============================================================================ */

typedef struct {
    uint32_t state[8];
    uint64_t count;
    uint8_t  buffer[64];
} sha256_internal_ctx_t;

#define ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x)       (ROTR32(x, 2) ^ ROTR32(x, 13) ^ ROTR32(x, 22))
#define EP1(x)       (ROTR32(x, 6) ^ ROTR32(x, 11) ^ ROTR32(x, 25))
#define SIG0(x)      (ROTR32(x, 7) ^ ROTR32(x, 18) ^ ((x) >> 3))
#define SIG1(x)      (ROTR32(x, 17) ^ ROTR32(x, 19) ^ ((x) >> 10))

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static void sha256_transform(sha256_internal_ctx_t *ctx, const uint8_t data[64]) {
    uint32_t a, b, c, d, e, f, g, h, m[64];
    for (size_t i = 0; i < 16; i++) {
        m[i] = ((uint32_t)data[i * 4] << 24) |
               ((uint32_t)data[i * 4 + 1] << 16) |
               ((uint32_t)data[i * 4 + 2] << 8) |
               ((uint32_t)data[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        m[i] = SIG1(m[i - 2]) + m[i - 7] + SIG0(m[i - 15]) + m[i - 16];
    }
    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + EP1(e) + CH(e, f, g) + K256[i] + m[i];
        uint32_t t2 = EP0(a) + MAJ(a, b, c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(sha256_internal_ctx_t *ctx) {
    ctx->count = 0;
    ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
}

static void sha256_update(sha256_internal_ctx_t *ctx, const uint8_t *data, size_t len) {
    size_t buffer_idx = (size_t)(ctx->count & 0x3f);
    ctx->count += len;
    size_t left = len;
    const uint8_t *p = data;

    if (buffer_idx > 0) {
        size_t to_fill = 64 - buffer_idx;
        if (left < to_fill) {
            memcpy(&ctx->buffer[buffer_idx], p, left);
            return;
        }
        memcpy(&ctx->buffer[buffer_idx], p, to_fill);
        sha256_transform(ctx, ctx->buffer);
        p += to_fill;
        left -= to_fill;
    }

    while (left >= 64) {
        sha256_transform(ctx, p);
        p += 64;
        left -= 64;
    }

    if (left > 0) {
        memcpy(ctx->buffer, p, left);
    }
}

static void sha256_final(sha256_internal_ctx_t *ctx, uint8_t hash[32]) {
    size_t buffer_idx = (size_t)(ctx->count & 0x3f);
    ctx->buffer[buffer_idx++] = 0x80;

    if (buffer_idx > 56) {
        memset(&ctx->buffer[buffer_idx], 0, 64 - buffer_idx);
        sha256_transform(ctx, ctx->buffer);
        buffer_idx = 0;
    }
    memset(&ctx->buffer[buffer_idx], 0, 56 - buffer_idx);

    uint64_t total_bits = ctx->count * 8;
    for (int i = 0; i < 8; i++) {
        ctx->buffer[56 + i] = (uint8_t)((total_bits >> (56 - i * 8)) & 0xff);
    }
    sha256_transform(ctx, ctx->buffer);

    for (size_t i = 0; i < 8; i++) {
        hash[i * 4]     = (uint8_t)((ctx->state[i] >> 24) & 0xff);
        hash[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xff);
        hash[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xff);
        hash[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xff);
    }
    crypto_wipe(ctx, sizeof(*ctx));
}

void crypto_sha256(uint8_t hash[RICO_SHA256_DIGEST_SIZE], const uint8_t *data, size_t len) {
    if (!hash) return;
    sha256_internal_ctx_t ctx;
    sha256_init(&ctx);
    if (data && len > 0) {
        sha256_update(&ctx, data, len);
    }
    sha256_final(&ctx, hash);
}

void crypto_hmac_sha256(uint8_t out[RICO_SHA256_DIGEST_SIZE],
                        const uint8_t *key, size_t key_len,
                        const uint8_t *data, size_t data_len)
{
    if (!out) return;
    uint8_t k[64] = {0};
    if (key && key_len > 64) {
        crypto_sha256(k, key, key_len);
    } else if (key && key_len > 0) {
        memcpy(k, key, key_len);
    }

    uint8_t k_ipad[64];
    uint8_t k_opad[64];
    for (int i = 0; i < 64; i++) {
        k_ipad[i] = k[i] ^ 0x36;
        k_opad[i] = k[i] ^ 0x5c;
    }

    uint8_t inner_hash[32];
    sha256_internal_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, k_ipad, 64);
    if (data && data_len > 0) {
        sha256_update(&ctx, data, data_len);
    }
    sha256_final(&ctx, inner_hash);

    sha256_init(&ctx);
    sha256_update(&ctx, k_opad, 64);
    sha256_update(&ctx, inner_hash, 32);
    sha256_final(&ctx, out);

    crypto_wipe(k, sizeof(k));
    crypto_wipe(k_ipad, sizeof(k_ipad));
    crypto_wipe(k_opad, sizeof(k_opad));
    crypto_wipe(inner_hash, sizeof(inner_hash));
}

int crypto_hkdf_sha256(uint8_t *out, size_t out_len,
                       const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *salt, size_t salt_len,
                       const uint8_t *info, size_t info_len)
{
    if (!out || out_len == 0 || out_len > (size_t)255 * 32) return -1;
    if (!ikm && ikm_len > 0) return -1;

    uint8_t prk[32];
    static const uint8_t zero_salt[32] = {0};
    if (!salt || salt_len == 0) {
        salt = zero_salt;
        salt_len = 32;
    }
    crypto_hmac_sha256(prk, salt, salt_len, ikm, ikm_len);

    uint8_t t[32] = {0};
    size_t t_len = 0;
    size_t generated = 0;
    uint8_t counter = 1;

    while (generated < out_len) {
        uint8_t k_ipad[64], k_opad[64];
        for (int i = 0; i < 64; i++) {
            k_ipad[i] = (i < 32 ? prk[i] : 0) ^ 0x36;
            k_opad[i] = (i < 32 ? prk[i] : 0) ^ 0x5c;
        }

        uint8_t inner[32];
        sha256_internal_ctx_t ctx;
        sha256_init(&ctx);
        sha256_update(&ctx, k_ipad, 64);
        if (t_len > 0) sha256_update(&ctx, t, t_len);
        if (info && info_len > 0) sha256_update(&ctx, info, info_len);
        sha256_update(&ctx, &counter, 1);
        sha256_final(&ctx, inner);

        sha256_init(&ctx);
        sha256_update(&ctx, k_opad, 64);
        sha256_update(&ctx, inner, 32);
        sha256_final(&ctx, t);
        t_len = 32;

        size_t to_copy = (out_len - generated < 32) ? (out_len - generated) : 32;
        memcpy(out + generated, t, to_copy);
        generated += to_copy;
        counter++;

        crypto_wipe(k_ipad, sizeof(k_ipad));
        crypto_wipe(k_opad, sizeof(k_opad));
        crypto_wipe(inner, sizeof(inner));
    }

    crypto_wipe(prk, sizeof(prk));
    crypto_wipe(t, sizeof(t));
    return 0;
}

/* ============================================================================
 * X25519 ECDH (RFC 7748)
 * ============================================================================ */

int crypto_generate_x25519_keypair(uint8_t pub[RICO_X25519_KEY_SIZE],
                                   uint8_t priv[RICO_X25519_KEY_SIZE])
{
    if (!pub || !priv) return -1;
    if (crypto_random_bytes(priv, RICO_X25519_KEY_SIZE) != 0) {
        return -1;
    }
    crypto_x25519_public_key(pub, priv);
    return 0;
}

int crypto_derive_x25519_shared(uint8_t shared[RICO_X25519_KEY_SIZE],
                                const uint8_t priv[RICO_X25519_KEY_SIZE],
                                const uint8_t peer_pub[RICO_X25519_KEY_SIZE])
{
    if (!shared || !priv || !peer_pub) return -1;
    crypto_x25519(shared, priv, peer_pub);

    // Düşük dereceli nokta / all-zero paylaşım tespiti ve reddi (RFC 7748)
    uint8_t acc = 0;
    for (size_t i = 0; i < RICO_X25519_KEY_SIZE; i++) {
        acc |= shared[i];
    }
    if (acc == 0) {
        crypto_wipe(shared, RICO_X25519_KEY_SIZE);
        return -1; // Fail-closed: zayıf anahtar reddedildi
    }
    return 0;
}

int crypto_derive_hkdf_session_key(uint8_t key_out[RICO_AEAD_KEY_SIZE],
                                   const uint8_t shared[RICO_X25519_KEY_SIZE],
                                   const uint8_t *salt, size_t salt_len,
                                   const uint8_t *info, size_t info_len)
{
    if (!key_out || !shared) return -1;
    return crypto_hkdf_sha256(key_out, RICO_AEAD_KEY_SIZE,
                              shared, RICO_X25519_KEY_SIZE,
                              salt, salt_len,
                              info, info_len);
}

int crypto_derive_directional_session_keys(uint8_t c2s_key[RICO_AEAD_KEY_SIZE],
                                           uint8_t s2c_key[RICO_AEAD_KEY_SIZE],
                                           const uint8_t shared[RICO_X25519_KEY_SIZE],
                                           const uint8_t *salt, size_t salt_len)
{
    if (!c2s_key || !s2c_key || !shared) return -1;
    if (crypto_derive_hkdf_session_key(c2s_key, shared, salt, salt_len,
                                       (const uint8_t*)RICO_HKDF_INFO_C2S,
                                       strlen(RICO_HKDF_INFO_C2S)) != 0) {
        return -1;
    }
    if (crypto_derive_hkdf_session_key(s2c_key, shared, salt, salt_len,
                                       (const uint8_t*)RICO_HKDF_INFO_S2C,
                                       strlen(RICO_HKDF_INFO_S2C)) != 0) {
        return -1;
    }
    return 0;
}

/* ============================================================================
 * Ed25519 Dijital İmza (RFC 8032)
 * ============================================================================ */

int crypto_verify_ed25519(const uint8_t pub[RICO_ED25519_PUBKEY_SIZE],
                          const uint8_t msg_hash[RICO_SHA256_DIGEST_SIZE],
                          const uint8_t sig[RICO_ED25519_SIG_SIZE])
{
    if (!pub || !msg_hash || !sig) return -1;
    int res = crypto_ed25519_check(sig, pub, msg_hash, RICO_SHA256_DIGEST_SIZE);
    return (res == 0) ? 0 : -1;
}

int crypto_verify_ed25519_msg(const uint8_t pub[RICO_ED25519_PUBKEY_SIZE],
                              const uint8_t *msg, size_t msg_len,
                              const uint8_t sig[RICO_ED25519_SIG_SIZE])
{
    if (!pub || !sig) return -1;
    if (msg_len > 0 && !msg) return -1;
    int res = crypto_ed25519_check(sig, pub, msg, msg_len);
    return (res == 0) ? 0 : -1;
}

void crypto_generate_ed25519_keypair(uint8_t pub[RICO_ED25519_PUBKEY_SIZE],
                                     uint8_t priv[RICO_ED25519_PRIVKEY_SIZE],
                                     const uint8_t seed[32])
{
    if (!pub || !priv || !seed) return;
    uint8_t seed_copy[32];
    memcpy(seed_copy, seed, 32);
    crypto_ed25519_key_pair(priv, pub, seed_copy);
    crypto_wipe(seed_copy, sizeof(seed_copy));
}

void crypto_sign_ed25519(uint8_t sig[RICO_ED25519_SIG_SIZE],
                         const uint8_t priv[RICO_ED25519_PRIVKEY_SIZE],
                         const uint8_t *msg, size_t msg_len)
{
    if (!sig || !priv) return;
    if (msg_len > 0 && !msg) return;
    crypto_ed25519_sign(sig, priv, msg, msg_len);
}

int crypto_generate_ephemeral_ed25519_keypair(uint8_t pub[RICO_ED25519_PUBKEY_SIZE],
                                              uint8_t priv[RICO_ED25519_PRIVKEY_SIZE])
{
    if (!pub || !priv) return -1;
    uint8_t seed[32];
    if (crypto_random_bytes(seed, 32) != 0) return -1;
    crypto_generate_ed25519_keypair(pub, priv, seed);
    crypto_secure_wipe(seed, sizeof(seed));
    return 0;
}

void crypto_compute_evidence_attestation_digest(const char *task_id,
                                                uint32_t chunk_seq,
                                                const char *artifact_sha,
                                                uint8_t digest_out[RICO_SHA256_DIGEST_SIZE])
{
    if (!digest_out) return;
    sha256_internal_ctx_t ctx;
    sha256_init(&ctx);
    if (task_id) {
        sha256_update(&ctx, (const uint8_t*)task_id, strlen(task_id));
    }
    uint8_t seq_bytes[4];
    seq_bytes[0] = (uint8_t)((chunk_seq >> 24) & 0xFF);
    seq_bytes[1] = (uint8_t)((chunk_seq >> 16) & 0xFF);
    seq_bytes[2] = (uint8_t)((chunk_seq >> 8) & 0xFF);
    seq_bytes[3] = (uint8_t)(chunk_seq & 0xFF);
    sha256_update(&ctx, seq_bytes, 4);
    if (artifact_sha) {
        sha256_update(&ctx, (const uint8_t*)artifact_sha, strlen(artifact_sha));
    }
    sha256_final(&ctx, digest_out);
}

int crypto_sign_evidence_attestation(uint8_t sig_out[RICO_ED25519_SIG_SIZE],
                                     const uint8_t priv[RICO_ED25519_PRIVKEY_SIZE],
                                     const char *task_id,
                                     uint32_t chunk_seq,
                                     const char *artifact_sha)
{
    if (!sig_out || !priv) return -1;
    uint8_t digest[RICO_SHA256_DIGEST_SIZE];
    crypto_compute_evidence_attestation_digest(task_id, chunk_seq, artifact_sha, digest);
    crypto_sign_ed25519(sig_out, priv, digest, sizeof(digest));
    crypto_secure_wipe(digest, sizeof(digest));
    return 0;
}

int crypto_verify_evidence_attestation(const uint8_t pub[RICO_ED25519_PUBKEY_SIZE],
                                       const uint8_t sig[RICO_ED25519_SIG_SIZE],
                                       const char *task_id,
                                       uint32_t chunk_seq,
                                       const char *artifact_sha)
{
    if (!pub || !sig) return -1;
    uint8_t digest[RICO_SHA256_DIGEST_SIZE];
    crypto_compute_evidence_attestation_digest(task_id, chunk_seq, artifact_sha, digest);
    int rc = crypto_verify_ed25519(pub, digest, sig);
    crypto_secure_wipe(digest, sizeof(digest));
    return rc;
}

/* ============================================================================
 * RFC 8439 ChaCha20-Poly1305 AEAD Şifreleme ve Doğrulama
 * ============================================================================ */

int crypto_aead_encrypt(uint8_t *ciphertext,
                        uint8_t tag[RICO_AEAD_TAG_SIZE],
                        const uint8_t *plaintext, size_t len,
                        const uint8_t key[RICO_AEAD_KEY_SIZE],
                        const uint8_t nonce[RICO_AEAD_NONCE_SIZE],
                        const uint8_t *ad, size_t ad_len)
{
    if ((len > 0 && !ciphertext) || !tag || !key || !nonce) return -1;
    if (len > 0 && !plaintext) return -1;
    if (ad_len > 0 && !ad) return -1;

    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, key, nonce);
    crypto_aead_write(&ctx, ciphertext, tag, ad, ad_len, plaintext, len);
    crypto_wipe(&ctx, sizeof(ctx));
    return 0;
}

int crypto_aead_decrypt(uint8_t *plaintext,
                        const uint8_t *ciphertext, size_t len,
                        const uint8_t tag[RICO_AEAD_TAG_SIZE],
                        const uint8_t key[RICO_AEAD_KEY_SIZE],
                        const uint8_t nonce[RICO_AEAD_NONCE_SIZE],
                        const uint8_t *ad, size_t ad_len)
{
    if ((len > 0 && !plaintext) || !tag || !key || !nonce) return -1;
    if (len > 0 && !ciphertext) return -1;
    if (ad_len > 0 && !ad) return -1;

    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, key, nonce);
    int res = crypto_aead_read(&ctx, plaintext, tag, ad, ad_len, ciphertext, len);
    crypto_wipe(&ctx, sizeof(ctx));
    return (res == 0) ? 0 : -1;
}
