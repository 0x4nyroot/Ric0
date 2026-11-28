#ifndef RUNNER_HANDSHAKE_H
#define RUNNER_HANDSHAKE_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "protocol.h"
#include "crypto.h"

#define RICO_HANDSHAKE_INIT_PAYLOAD_SIZE 44  // 32B c_pub + 12B client_nonce
#define RICO_HANDSHAKE_RESP_PAYLOAD_SIZE 96  // 32B s_pub + 64B Ed25519 signature
#define RICO_HANDSHAKE_HASH_INPUT_SIZE   76  // 32B c_pub + 32B s_pub + 12B client_nonce
#define RICO_HANDSHAKE_ESTAB_PAYLOAD_SIZE 20 // Doğrulama yükü ("RICO_SESSION_OK_V3")

typedef enum {
    HANDSHAKE_STATE_INIT = 0,
    HANDSHAKE_STATE_WAIT_RESP,
    HANDSHAKE_STATE_ESTABLISHED,
    HANDSHAKE_STATE_FAILED
} handshake_state_t;

typedef enum {
    HANDSHAKE_OK                  =  0,
    HANDSHAKE_ERR_NULL_PTR        = -1,
    HANDSHAKE_ERR_INVALID_STATE   = -2,
    HANDSHAKE_ERR_KEYGEN_FAILED   = -3,
    HANDSHAKE_ERR_BUFFER_SMALL    = -4,
    HANDSHAKE_ERR_BAD_FRAME_TYPE  = -5,
    HANDSHAKE_ERR_PAYLOAD_SIZE    = -6,
    HANDSHAKE_ERR_SIG_VERIFY_FAIL = -7, // MITM veya sahte sunucu tespiti
    HANDSHAKE_ERR_ECDH_FAILED     = -8,
    HANDSHAKE_ERR_HKDF_FAILED     = -9
} handshake_status_t;

typedef struct {
    handshake_state_t state;
    uint8_t  c_priv[RICO_X25519_KEY_SIZE];
    uint8_t  c_pub[RICO_X25519_KEY_SIZE];
    uint8_t  client_nonce[RICO_AEAD_NONCE_SIZE];
    uint8_t  cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE];
    uint8_t  s_pub[RICO_X25519_KEY_SIZE];
    uint8_t  session_key[RICO_AEAD_KEY_SIZE];
    uint8_t  key_c2s[RICO_AEAD_KEY_SIZE];
    uint8_t  key_s2c[RICO_AEAD_KEY_SIZE];
    uint32_t stream_id;
    uint32_t sequence_counter;
    bool     established;
} handshake_client_ctx_t;

/*
 * İstemci El Sıkışma API'si
 */
int  handshake_client_init(handshake_client_ctx_t *ctx,
                           const uint8_t cp_master_pubkey[RICO_ED25519_PUBKEY_SIZE],
                           uint32_t stream_id);

int  handshake_client_create_init_frame(handshake_client_ctx_t *ctx,
                                        frame_header_t *hdr_out,
                                        uint8_t payload_out[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE]);

int  handshake_client_process_resp_frame(handshake_client_ctx_t *ctx,
                                         const frame_header_t *hdr,
                                         const uint8_t *payload,
                                         size_t payload_len);

#define RICO_HANDSHAKE_MAX_LOCAL_IPS 16
#define RICO_HANDSHAKE_ESTAB_MAX_PAYLOAD 1536

int  handshake_client_create_estab_frame(handshake_client_ctx_t *ctx,
                                         frame_header_t *hdr_out,
                                         uint8_t enc_payload_out[RICO_HANDSHAKE_ESTAB_PAYLOAD_SIZE],
                                         uint8_t tag_out[RICO_AEAD_TAG_SIZE]);

int  handshake_client_create_estab_frame_with_ips(handshake_client_ctx_t *ctx,
                                                  const char local_ips[][64],
                                                  size_t ip_count,
                                                  frame_header_t *hdr_out,
                                                  uint8_t *enc_payload_out,
                                                  size_t enc_payload_cap,
                                                  size_t *enc_payload_len_out,
                                                  uint8_t tag_out[RICO_AEAD_TAG_SIZE]);

void handshake_client_wipe(handshake_client_ctx_t *ctx);

/*
 * Test & Simülasyon Yardımcısı: Sunucu El Sıkışma İşleyicisi
 */
int  handshake_server_simulate_response(const uint8_t init_payload[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE],
                                        const uint8_t cp_master_privkey[RICO_ED25519_PRIVKEY_SIZE],
                                        uint8_t resp_payload_out[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE],
                                        uint8_t server_session_key_out[RICO_AEAD_KEY_SIZE]);

#endif // RUNNER_HANDSHAKE_H
