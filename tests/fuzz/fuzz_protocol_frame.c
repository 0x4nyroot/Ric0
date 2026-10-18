#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "protocol.h"
#include "crypto.h"
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/**
 * libFuzzer and AFL++ Target: Wire Protocol v3 Frame Parser
 *
 * Subject under test: frame_header_decode, frame_header_validate,
 * construct_rfc8439_nonce, and payload boundary checks.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0) {
        return 0;
    }

    // 1. Fuzz frame header decode
    frame_header_t hdr;
    int rc = frame_header_decode(data, size, &hdr);
    if (rc == RICO_PROTO_OK) {
        // 2. If decoded successfully, validate header invariants
        int v_rc = frame_header_validate(&hdr);
        if (v_rc == RICO_PROTO_OK) {
            // 3. Fuzz nonce construction with header fields
            uint8_t nonce[12];
            construct_rfc8439_nonce(nonce, hdr.stream_id, (hdr.flags & 0x01) != 0, hdr.sequence_number);

            // 4. Test re-encoding
            uint8_t enc_buf[RICO_HEADER_SIZE];
            frame_header_encode(&hdr, enc_buf, sizeof(enc_buf));
        }
    }

    return 0;
}

#ifndef LIBFUZZER_STANDALONE
// Fallback main for compilation without -fsanitize=fuzzer (AFL++ / generic seed runner)
int main(int argc, char **argv) {
    if (argc < 2) {
        // Run self-test with synthesized mutant buffer
        uint8_t sample[48];
        memset(sample, 0x41, sizeof(sample));
        LLVMFuzzerTestOneInput(sample, sizeof(sample));
        printf("[FUZZ] Self-test sample executed successfully.\n");
        return 0;
    }

    for (int i = 1; i < argc; i++) {
        FILE *f = fopen(argv[i], "rb");
        if (!f) continue;
        fseek(f, 0, SEEK_END);
        long len = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (len > 0 && len < (16 * 1024 * 1024)) {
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
