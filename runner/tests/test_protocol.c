#include "protocol.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>

int main(void) {
    printf("[RUNNER TEST] Running protocol and anti-replay tests...\n");

    // Test 1: Header size must strictly be 32 bytes
    assert(sizeof(frame_header_t) == RICO_HEADER_SIZE);

    // Test 2: Replay window sequence validation
    replay_window_t w;
    replay_window_init(&w);

    assert(replay_check_and_update(&w, 10) == true);
    assert(replay_check_and_update(&w, 11) == true);
    assert(replay_check_and_update(&w, 12) == true);

    // Replay exact packet 11 -> must drop
    assert(replay_check_and_update(&w, 11) == false);

    // Out of order within window: seq 9
    assert(replay_check_and_update(&w, 9) == true);
    // Replay seq 9 -> must drop
    assert(replay_check_and_update(&w, 9) == false);

    // Ancient packet: seq 100 followed by seq 10 (diff 90 >= 64) -> must drop
    assert(replay_check_and_update(&w, 100) == true);
    assert(replay_check_and_update(&w, 10) == false);

    // Test 3: RFC 8439 Deterministic Nonce Construction
    uint8_t nonce1[12];
    uint8_t nonce2[12];
    construct_rfc8439_nonce(nonce1, 1, false, 42); // Control Plane, stream 1, packet 42
    construct_rfc8439_nonce(nonce2, 1, true, 42);  // Runner, stream 1, packet 42

    // Nonces must be strictly different due to role bit
    assert(memcmp(nonce1, nonce2, 12) != 0);
    assert((nonce1[0] & 0x80) == 0); // Control Plane MSB = 0
    assert((nonce2[0] & 0x80) != 0); // Runner MSB = 1

    printf("  ✓ All protocol, anti-replay, and nonce tests passed successfully.\n");
    return 0;
}
