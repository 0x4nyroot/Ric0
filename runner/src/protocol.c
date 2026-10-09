#include "protocol.h"
#include <string.h>

void replay_window_init(replay_window_t *w) {
    if (!w) return;
    w->last_seq = 0;
    w->window_bitmap = 0;
    w->initialized = false;
}

bool replay_check_and_update(replay_window_t *w, uint32_t seq) {
    if (!w) return false;

    if (!w->initialized) {
        w->last_seq = seq;
        w->window_bitmap = 1ULL;
        w->initialized = true;
        return true;
    }

    int32_t diff = (int32_t)(seq - w->last_seq);

    if (diff > 0) { // New higher sequence number
        if (diff < REPLAY_WINDOW_SIZE) {
            w->window_bitmap = (w->window_bitmap << diff) | 1ULL;
        } else {
            w->window_bitmap = 1ULL; // Reset on large jump
        }
        w->last_seq = seq;
        return true;
    }

    // Packet is older or reordered within window
    uint32_t abs_diff = (uint32_t)(-diff);
    if (abs_diff >= REPLAY_WINDOW_SIZE) {
        return false; // Too old, drop
    }

    if (w->window_bitmap & (1ULL << abs_diff)) {
        return false; // Already processed replay packet, drop
    }

    w->window_bitmap |= (1ULL << abs_diff);
    return true; // Valid out-of-order packet within window
}

void construct_rfc8439_nonce(uint8_t nonce_out[12], uint32_t stream_id, bool is_runner, uint64_t packet_counter) {
    if (!nonce_out) return;

    // Bytes 0..3: Stream ID with MSB representing sender role (0=CP, 1=Runner)
    uint32_t stream_field = (stream_id & 0x7FFFFFFF);
    if (is_runner) {
        stream_field |= 0x80000000;
    }

    nonce_out[0] = (uint8_t)((stream_field >> 24) & 0xFF);
    nonce_out[1] = (uint8_t)((stream_field >> 16) & 0xFF);
    nonce_out[2] = (uint8_t)((stream_field >> 8) & 0xFF);
    nonce_out[3] = (uint8_t)(stream_field & 0xFF);

    // Bytes 4..11: 64-bit monotonic packet counter (Big Endian)
    for (int i = 0; i < 8; i++) {
        nonce_out[4 + i] = (uint8_t)((packet_counter >> (56 - i * 8)) & 0xFF);
    }
}
