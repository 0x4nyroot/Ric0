#include "handshake.h"
#include <string.h>

static const char RICO_SESSION_ESTAB_TOKEN[] = "RICO_SESSION_OK_V3\0";

int handshake_client_init(handshake_client_ctx_t *ctx,
                          const uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE],
                          uint32_t stream_id)
{
    if (!ctx || !cp_master_pubkey) return HANDSHAKE_ERR_NULL_PTR;

    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->cp_master_pubkey, cp_master_pubkey, RICO_ED25519_PUBKEY_SIZE);
    ctx->stream_id = stream_id;
    ctx->sequence_counter = 1;
    ctx->state = HANDSHAKE_STATE_INIT;
    ctx->established = false;

    return HANDSHAKE_OK;
}

int handshake_client_create_init_frame(handshake_client_ctx_t *ctx,
                                       frame_header_t *hdr_out,
                                       uint8_t payload_out[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE])
{
    if (!ctx || !hdr_out || !payload_out) return HANDSHAKE_ERR_NULL_PTR;
    if (ctx->state != HANDSHAKE_STATE_INIT) return HANDSHAKE_ERR_INVALID_STATE;

    if (crypto_generate_x25519_keypair(ctx->c_pub, ctx->c_priv) != 0) {
        handshake_client_wipe(ctx);
        ctx->state = HANDSHAKE_STATE_FAILED;
        return HANDSHAKE_ERR_KEYGEN_FAILED;
    }

    if (crypto_random_bytes(ctx->client_nonce, RICO_AEAD_NONCE_SIZE) != 0) {
        handshake_client_wipe(ctx);
        ctx->state = HANDSHAKE_STATE_FAILED;
        return HANDSHAKE_ERR_KEYGEN_FAILED;
    }

    // Payload: [0..31]: c_pub, [32..43]: client_nonce
    memcpy(payload_out, ctx->c_pub, RICO_X25519_KEY_SIZE);
    memcpy(payload_out + RICO_X25519_KEY_SIZE, ctx->client_nonce, RICO_AEAD_NONCE_SIZE);

    memset(hdr_out, 0, sizeof(*hdr_out));
    hdr_out->magic           = RICO_PROTO_MAGIC;
    hdr_out->version         = RICO_PROTO_VERSION;
    hdr_out->frame_type      = FRAME_HANDSHAKE_INIT;
    hdr_out->flags           = 0;
    hdr_out->reserved        = 0;
    hdr_out->stream_id       = (uint16_t)(ctx->stream_id & 0xFFFF);
    hdr_out->padding         = 0;
    hdr_out->sequence_number = ctx->sequence_counter++;
    hdr_out->payload_length  = RICO_HANDSHAKE_INIT_PAYLOAD_SIZE;
    memcpy(hdr_out->nonce, ctx->client_nonce, RICO_AEAD_NONCE_SIZE);

    ctx->state = HANDSHAKE_STATE_WAIT_RESP;
    return HANDSHAKE_OK;
}

int handshake_client_process_resp_frame(handshake_client_ctx_t *ctx,
                                        const frame_header_t *hdr,
                                        const uint8_t *payload,
                                        size_t payload_len)
{
    if (!ctx || !hdr || !payload) return HANDSHAKE_ERR_NULL_PTR;
    if (ctx->state != HANDSHAKE_STATE_WAIT_RESP) return HANDSHAKE_ERR_INVALID_STATE;

    if (hdr->frame_type != FRAME_HANDSHAKE_RESP) {
        handshake_client_wipe(ctx);
        ctx->state = HANDSHAKE_STATE_FAILED;
        return HANDSHAKE_ERR_BAD_FRAME_TYPE;
    }

    if (payload_len < RICO_HANDSHAKE_RESP_PAYLOAD_SIZE ||
        hdr->payload_length < RICO_HANDSHAKE_RESP_PAYLOAD_SIZE) {
        handshake_client_wipe(ctx);
        ctx->state = HANDSHAKE_STATE_FAILED;
        return HANDSHAKE_ERR_PAYLOAD_SIZE;
    }

    const uint8_t *server_pub = payload;
    const uint8_t *signature = payload + RICO_X25519_KEY_SIZE;

    // HandshakeHash = SHA256(c_pub || s_pub || client_nonce)
    uint8_t hash_input[RICO_HANDSHAKE_HASH_INPUT_SIZE];
    memcpy(hash_input, ctx->c_pub, RICO_X25519_KEY_SIZE);
    memcpy(hash_input + RICO_X25519_KEY_SIZE, server_pub, RICO_X25519_KEY_SIZE);
    memcpy(hash_input + ((size_t)RICO_X25519_KEY_SIZE * 2), ctx->client_nonce, RICO_AEAD_NONCE_SIZE);

    uint8_t handshake_hash[RICO_SHA256_DIGEST_SIZE];
    crypto_sha256(handshake_hash, hash_input, sizeof(hash_input));

    // Ed25519 Doğrulama (Fail-Closed)
    if (crypto_verify_ed25519(ctx->cp_master_pubkey, handshake_hash, signature) != 0) {
        handshake_client_wipe(ctx);
        ctx->state = HANDSHAKE_STATE_FAILED;
        return HANDSHAKE_ERR_SIG_VERIFY_FAIL; // Sahte imza veya tahrif edilmiş sunucu açık anahtarı
    }

    // Shared Secret = X25519(c_priv, s_pub)
    uint8_t shared[RICO_X25519_KEY_SIZE];
    if (crypto_derive_x25519_shared(shared, ctx->c_priv, server_pub) != 0) {
        handshake_client_wipe(ctx);
        ctx->state = HANDSHAKE_STATE_FAILED;
        return HANDSHAKE_ERR_ECDH_FAILED;
    }

    // SessionKey = HKDF_SHA256(shared, salt=client_nonce, "rico-v3-wire-key")
    if (crypto_derive_hkdf_session_key(ctx->session_key, shared,
                                       ctx->client_nonce, RICO_AEAD_NONCE_SIZE,
                                       (const uint8_t*)RICO_WIRE_KEY_INFO,
                                       strlen(RICO_WIRE_KEY_INFO)) != 0) {
        crypto_secure_wipe(shared, sizeof(shared));
        handshake_client_wipe(ctx);
        ctx->state = HANDSHAKE_STATE_FAILED;
        return HANDSHAKE_ERR_HKDF_FAILED;
    }

    if (crypto_derive_directional_session_keys(ctx->key_c2s, ctx->key_s2c, shared,
                                              ctx->client_nonce, RICO_AEAD_NONCE_SIZE) != 0) {
        crypto_secure_wipe(shared, sizeof(shared));
        handshake_client_wipe(ctx);
        ctx->state = HANDSHAKE_STATE_FAILED;
        return HANDSHAKE_ERR_HKDF_FAILED;
    }

    // Geçici sırları RAM'den derhal temizle
    crypto_secure_wipe(shared, sizeof(shared));
    crypto_secure_wipe(ctx->c_priv, sizeof(ctx->c_priv));
    memcpy(ctx->s_pub, server_pub, RICO_X25519_KEY_SIZE);

    ctx->state = HANDSHAKE_STATE_ESTABLISHED;
    ctx->established = true;
    return HANDSHAKE_OK;
}

static int handshake_encrypt_estab_payload(handshake_client_ctx_t *ctx,
                                         const uint8_t *plaintext,
                                         size_t plaintext_len,
                                         frame_header_t *hdr_out,
                                         uint8_t *enc_payload_out,
                                         uint8_t tag_out[RICO_AEAD_TAG_SIZE])
{
    uint8_t nonce[RICO_AEAD_NONCE_SIZE];
    construct_rfc8439_nonce(nonce, ctx->stream_id, true, ctx->sequence_counter);

    memset(hdr_out, 0, sizeof(*hdr_out));
    hdr_out->magic           = RICO_PROTO_MAGIC;
    hdr_out->version         = RICO_PROTO_VERSION;
    hdr_out->frame_type      = FRAME_SESSION_ESTABLISHED;
    hdr_out->flags           = FLAG_ENCRYPTED;
    hdr_out->reserved        = 0;
    hdr_out->stream_id       = (uint16_t)(ctx->stream_id & 0xFFFF);
    hdr_out->padding         = 0;
    hdr_out->sequence_number = ctx->sequence_counter++;
    hdr_out->payload_length  = (uint32_t)plaintext_len;
    memcpy(hdr_out->nonce, nonce, RICO_AEAD_NONCE_SIZE);

    uint8_t aad[RICO_AAD_SIZE];
    if (frame_header_serialize_aad(hdr_out, aad, sizeof(aad)) != 0) {
        return -1;
    }

    if (crypto_aead_encrypt(enc_payload_out, tag_out,
                            plaintext, plaintext_len,
                            ctx->session_key, nonce, aad, sizeof(aad)) != 0) {
        return -1;
    }
    return HANDSHAKE_OK;
}

static bool is_valid_ip_char(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F') ||
           c == '.' || c == ':';
}

int handshake_client_create_estab_frame(handshake_client_ctx_t *ctx,
                                        frame_header_t *hdr_out,
                                        uint8_t enc_payload_out[RICO_HANDSHAKE_ESTAB_PAYLOAD_SIZE],
                                        uint8_t tag_out[RICO_AEAD_TAG_SIZE])
{
    if (!ctx || !hdr_out || !enc_payload_out || !tag_out) return HANDSHAKE_ERR_NULL_PTR;
    if (ctx->state != HANDSHAKE_STATE_ESTABLISHED || !ctx->established) {
        return HANDSHAKE_ERR_INVALID_STATE;
    }

    uint8_t plaintext[RICO_HANDSHAKE_ESTAB_PAYLOAD_SIZE] = {0};
    memcpy(plaintext, RICO_SESSION_ESTAB_TOKEN, sizeof(RICO_SESSION_ESTAB_TOKEN));

    int rc = handshake_encrypt_estab_payload(ctx, plaintext, sizeof(plaintext), hdr_out, enc_payload_out, tag_out);
    crypto_secure_wipe(plaintext, sizeof(plaintext));
    return rc;
}

int handshake_client_create_estab_frame_with_ips(handshake_client_ctx_t *ctx,
                                                 const char local_ips[][64],
                                                 size_t ip_count,
                                                 frame_header_t *hdr_out,
                                                 uint8_t *enc_payload_out,
                                                 size_t enc_payload_cap,
                                                 size_t *enc_payload_len_out,
                                                 uint8_t tag_out[RICO_AEAD_TAG_SIZE])
{
    if (!ctx || !hdr_out || !enc_payload_out || !enc_payload_len_out || !tag_out) {
        return HANDSHAKE_ERR_NULL_PTR;
    }
    if (ctx->state != HANDSHAKE_STATE_ESTABLISHED || !ctx->established) {
        return HANDSHAKE_ERR_INVALID_STATE;
    }
    if (!local_ips || ip_count == 0) {
        if (enc_payload_cap < RICO_HANDSHAKE_ESTAB_PAYLOAD_SIZE) {
            return -1;
        }
        *enc_payload_len_out = RICO_HANDSHAKE_ESTAB_PAYLOAD_SIZE;
        return handshake_client_create_estab_frame(ctx, hdr_out, enc_payload_out, tag_out);
    }

    uint8_t plaintext[RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD];
    memset(plaintext, 0, sizeof(plaintext));
    const char *prefix = "RICO_SESSION_OK_V3|{\"local_ips\":[";
    size_t pos = strlen(prefix);
    if (pos + 4 >= sizeof(plaintext) || pos + 4 > enc_payload_cap) {
        return -1;
    }
    memcpy(plaintext, prefix, pos + 1);

    size_t emitted = 0;
    for (size_t i = 0; i < ip_count && i < RICO_HANDSHAKE_MAX_LOCAL_IPS; i++) {
        char sanitized[64];
        size_t slen = 0;
        for (size_t j = 0; j < 63 && local_ips[i][j] != '\0'; j++) {
            if (!is_valid_ip_char(local_ips[i][j])) {
                break;
            }
            sanitized[slen++] = local_ips[i][j];
        }
        sanitized[slen] = '\0';
        if (slen == 0) continue;

        size_t need = (emitted > 0 ? 1 : 0) + 1 + slen + 1;
        if (pos + need + 3 >= sizeof(plaintext) || pos + need + 3 > enc_payload_cap) {
            break;
        }
        if (emitted > 0) {
            plaintext[pos++] = ',';
        }
        plaintext[pos++] = '"';
        memcpy(plaintext + pos, sanitized, slen);
        pos += slen;
        plaintext[pos++] = '"';
        emitted++;
    }

    plaintext[pos++] = ']';
    plaintext[pos++] = '}';

    int rc = handshake_encrypt_estab_payload(ctx, plaintext, pos, hdr_out, enc_payload_out, tag_out);
    crypto_secure_wipe(plaintext, sizeof(plaintext));
    if (rc == HANDSHAKE_OK) {
        *enc_payload_len_out = pos;
    }
    return rc;
}

void handshake_client_wipe(handshake_client_ctx_t *ctx) {
    if (!ctx) return;
    crypto_secure_wipe(ctx->c_priv, sizeof(ctx->c_priv));
    crypto_secure_wipe(ctx->session_key, sizeof(ctx->session_key));
    crypto_secure_wipe(ctx->key_c2s, sizeof(ctx->key_c2s));
    crypto_secure_wipe(ctx->key_s2c, sizeof(ctx->key_s2c));
    ctx->established = false;
}

int handshake_server_simulate_response(const uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE],
                                       const uint8_t cp_master_privkey[RICO_ED25519_PRIVKEY_SIZE],
                                       uint8_t resp_payload_out[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE],
                                       uint8_t server_session_key_out[RICO_AEAD_KEY_SIZE])
{
    if (!init_payload || !cp_master_privkey || !resp_payload_out || !server_session_key_out) {
        return HANDSHAKE_ERR_NULL_PTR;
    }

    const uint8_t *c_pub = init_payload;
    const uint8_t *client_nonce = init_payload + RICO_X25519_KEY_SIZE;

    uint8_t s_pub[RICO_X25519_KEY_SIZE];
    uint8_t s_priv[RICO_X25519_KEY_SIZE];
    if (crypto_generate_x25519_keypair(s_pub, s_priv) != 0) {
        return HANDSHAKE_ERR_KEYGEN_FAILED;
    }

    uint8_t shared[RICO_X25519_KEY_SIZE];
    if (crypto_derive_x25519_shared(shared, s_priv, c_pub) != 0) {
        crypto_secure_wipe(s_priv, sizeof(s_priv));
        return HANDSHAKE_ERR_ECDH_FAILED;
    }

    // HandshakeHash = SHA256(c_pub || s_pub || client_nonce)
    uint8_t hash_input[RICO_HANDSHAKE_HASH_INPUT_SIZE];
    memcpy(hash_input, c_pub, RICO_X25519_KEY_SIZE);
    memcpy(hash_input + RICO_X25519_KEY_SIZE, s_pub, RICO_X25519_KEY_SIZE);
    memcpy(hash_input + ((size_t)RICO_X25519_KEY_SIZE * 2), client_nonce, RICO_AEAD_NONCE_SIZE);

    uint8_t handshake_hash[RICO_SHA256_DIGEST_SIZE];
    crypto_sha256(handshake_hash, hash_input, sizeof(hash_input));

    // Sign with Control Plane Master Private Key
    uint8_t sig[RICO_ED25519_SIG_SIZE];
    crypto_sign_ed25519(sig, cp_master_privkey, handshake_hash, sizeof(handshake_hash));

    // Response payload: [0..31]: s_pub, [32..95]: signature
    memcpy(resp_payload_out, s_pub, RICO_X25519_KEY_SIZE);
    memcpy(resp_payload_out + RICO_X25519_KEY_SIZE, sig, RICO_ED25519_SIG_SIZE);

    // Derive server session key with client_nonce salt
    crypto_derive_hkdf_session_key(server_session_key_out, shared,
                                   client_nonce, RICO_AEAD_NONCE_SIZE,
                                   (const uint8_t*)RICO_WIRE_KEY_INFO,
                                   strlen(RICO_WIRE_KEY_INFO));

    crypto_secure_wipe(s_priv, sizeof(s_priv));
    crypto_secure_wipe(shared, sizeof(shared));
    return HANDSHAKE_OK;
}
