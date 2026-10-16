#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "protocol.h"
#include "handshake.h"
#include "crypto.h"
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/**
 * libFuzzer and AFL++ Target: Wire Protocol v3 Handshake Fuzzer
 *
 * Subject under test: Handshake init parsing, response verification,
 * server simulated response under corrupted client inputs.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size < 4) {
        return 0;
    }

    uint8_t dummy_privkey[RICO_ED25519_PRIVKEY_SIZE];
    memset(dummy_privkey, 0x42, sizeof(dummy_privkey));
    uint8_t resp_payload[RICO_HANDSHAKE_RESP_PAYLOAD_SIZE];
    uint8_t server_session_key[RICO_AEAD_KEY_SIZE];

    // 1. Fuzz server handshake init processing
    if (size >= RICO_HANDSHAKE_INIT_PAYLOAD_SIZE) {
        handshake_server_simulate_response(data, dummy_privkey, resp_payload, server_session_key);
    }

    // 2. Fuzz client handshake response parsing
    handshake_client_ctx_t client_ctx;
    uint8_t master_pubkey[RICO_ED25519_PUBKEY_SIZE];
    memset(master_pubkey, 0x01, sizeof(master_pubkey));

    if (handshake_client_init(&client_ctx, master_pubkey, 1001) == HANDSHAKE_OK) {
        frame_header_t hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic = RICO_PROTO_MAGIC;
        hdr.version = RICO_PROTO_VERSION;
        hdr.frame_type = FRAME_HANDSHAKE_RESP;
        hdr.payload_length = (uint32_t)size;

        handshake_client_process_resp_frame(&client_ctx, &hdr, data, size);
        handshake_client_wipe(&client_ctx);
    }

    return 0;
}

#ifndef LIBFUZZER_STANDALONE
int main(int argc, char **argv) {
    if (argc < 2) {
        uint8_t sample[RICO_HANDSHAKE_INIT_PAYLOAD_SIZE + 10];
        memset(sample, 0x55, sizeof(sample));
        LLVMFuzzerTestOneInput(sample, sizeof(sample));
        printf("[FUZZ] Handshake self-test sample executed successfully.\n");
        return 0;
    }

    for (int i = 1; i < argc; i++) {
        FILE *f = fopen(argv[i], "rb");
        if (!f) continue;
        fseek(f, 0, SEEK_END);
        long len = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (len > 0 && len < 65536) {
            uint8_t *buf = (uint8_t *)malloc(len);
            if (buf && fread(buf, 1, len, f) == (size_t)len) {
                LLVMFuzzerTestOneInput(buf, len);
            }
            free(buf);
        }
        fclose(f);
    }
    return 0;
}
#endif
