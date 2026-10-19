#include "protocol.h"
#include "arena.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>

static void test_replay_window_and_nonce(void) {
    printf("  [TEST] Protocol header size, replay window & RFC 8439 nonce...\n");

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

    printf("    ✓ Replay window & deterministic nonce verified.\n");
}

static void test_rfc6479_sliding_window_comprehensive(void) {
    printf("  [TEST] RFC 6479 64-bit sliding window edge cases & wraparound...\n");

    replay_window_t w;
    replay_window_init(&w);

    // 0. NULL safety
    assert(replay_check_and_update(NULL, 100) == false);

    // 1. In-order sequence 1..64
    for (uint32_t i = 1; i <= 64; i++) {
        assert(replay_check_and_update(&w, i) == true);
    }
    // Replay check for each packet in the current window (1..64)
    for (uint32_t i = 1; i <= 64; i++) {
        assert(replay_check_and_update(&w, i) == false);
    }

    // 2. Out-of-order within 64-bit sliding window
    assert(replay_check_and_update(&w, 200) == true);
    // last_seq is now 200. Window covers [137..200]
    assert(replay_check_and_update(&w, 199) == true);
    assert(replay_check_and_update(&w, 199) == false); // duplicate
    assert(replay_check_and_update(&w, 150) == true);  // 50 behind < 64
    assert(replay_check_and_update(&w, 150) == false); // duplicate
    assert(replay_check_and_update(&w, 137) == true);  // 63 behind < 64
    assert(replay_check_and_update(&w, 137) == false); // duplicate
    assert(replay_check_and_update(&w, 136) == false); // 64 behind >= 64 (left of window drop)
    assert(replay_check_and_update(&w, 100) == false); // 100 behind >= 64 (ancient drop)

    // 3. Large jump (> 64 frames)
    assert(replay_check_and_update(&w, 500) == true);
    assert(replay_check_and_update(&w, 500) == false); // duplicate
    assert(replay_check_and_update(&w, 499) == true);  // 1 behind
    assert(replay_check_and_update(&w, 499) == false); // duplicate
    assert(replay_check_and_update(&w, 436) == false); // 64 behind (500 - 436 = 64) -> drop
    assert(replay_check_and_update(&w, 200) == false); // ancient drop

    // 4. Modulo 2^32 wraparound handling (RFC 1982 / RFC 4303 / RFC 6479)
    replay_window_t wrap_w;
    replay_window_init(&wrap_w);
    assert(replay_check_and_update(&wrap_w, 0xFFFFFFFEU) == true);
    assert(replay_check_and_update(&wrap_w, 0xFFFFFFFFU) == true);
    // Wrap to 0x00000000
    assert(replay_check_and_update(&wrap_w, 0x00000000U) == true);
    // Advance forward across boundary
    assert(replay_check_and_update(&wrap_w, 0x00000005U) == true);
    // Replays across boundary must be rejected
    assert(replay_check_and_update(&wrap_w, 0x00000000U) == false); // duplicate
    assert(replay_check_and_update(&wrap_w, 0xFFFFFFFFU) == false); // duplicate across 2^32 boundary
    assert(replay_check_and_update(&wrap_w, 0xFFFFFFFEU) == false); // duplicate across 2^32 boundary
    // Pre-boundary packet beyond 64 frames
    assert(replay_check_and_update(&wrap_w, 0xFFFFFFB0U) == false); // ancient drop

    printf("    ✓ RFC 6479 64-bit sliding window edge cases & wraparound verified.\n");
}

static void test_header_encode_decode_zerocopy(void) {
    printf("  [TEST] Header Big-Endian encoding & zero-copy parsing...\n");

    frame_header_t original_hdr;
    memset(&original_hdr, 0, sizeof(original_hdr));
    original_hdr.magic = RICO_PROTO_MAGIC;
    original_hdr.version = RICO_PROTO_VERSION;
    original_hdr.frame_type = FRAME_TASK_ASSIGN;
    original_hdr.flags = FLAG_ENCRYPTED | FLAG_LAST_CHUNK;
    original_hdr.reserved = 0;
    original_hdr.stream_id = 0x1234;
    original_hdr.padding = 0;
    original_hdr.sequence_number = 0x0ABCDEF0;
    original_hdr.payload_length = 512;
    for (int i = 0; i < 12; i++) original_hdr.nonce[i] = (uint8_t)(i + 1);

    uint8_t wire_bytes[RICO_HEADER_SIZE];
    assert(frame_header_encode(&original_hdr, wire_bytes, sizeof(wire_bytes)) == RICO_PROTO_OK);

    // Wire verification: Magic must be ASCII "RICO" (Big-Endian 0x52, 0x49, 0x43, 0x4F)
    assert(wire_bytes[0] == 0x52);
    assert(wire_bytes[1] == 0x49);
    assert(wire_bytes[2] == 0x43);
    assert(wire_bytes[3] == 0x4F);
    assert(wire_bytes[4] == 3);
    assert(wire_bytes[5] == FRAME_TASK_ASSIGN);
    assert(wire_bytes[6] == (FLAG_ENCRYPTED | FLAG_LAST_CHUNK));
    assert(wire_bytes[8] == 0x12 && wire_bytes[9] == 0x34);
    assert(wire_bytes[12] == 0x0A && wire_bytes[13] == 0xBC && wire_bytes[14] == 0xDE && wire_bytes[15] == 0xF0);
    assert(wire_bytes[16] == 0x00 && wire_bytes[17] == 0x00 && wire_bytes[18] == 0x02 && wire_bytes[19] == 0x00);

    // Zero-copy decoding
    frame_header_t decoded_hdr;
    assert(frame_header_decode(wire_bytes, sizeof(wire_bytes), &decoded_hdr) == RICO_PROTO_OK);

    assert(decoded_hdr.magic == original_hdr.magic);
    assert(decoded_hdr.version == original_hdr.version);
    assert(decoded_hdr.frame_type == original_hdr.frame_type);
    assert(decoded_hdr.flags == original_hdr.flags);
    assert(decoded_hdr.stream_id == original_hdr.stream_id);
    assert(decoded_hdr.sequence_number == original_hdr.sequence_number);
    assert(decoded_hdr.payload_length == original_hdr.payload_length);
    assert(memcmp(decoded_hdr.nonce, original_hdr.nonce, 12) == 0);

    printf("    ✓ Big-Endian header encoding and zero-copy decoding verified.\n");
}

static void test_header_validation_errors(void) {
    printf("  [TEST] Header boundary and protocol violation validation...\n");

    uint8_t wire_bytes[RICO_HEADER_SIZE];
    frame_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = RICO_PROTO_MAGIC;
    hdr.version = RICO_PROTO_VERSION;
    hdr.payload_length = 64;
    assert(frame_header_encode(&hdr, wire_bytes, sizeof(wire_bytes)) == RICO_PROTO_OK);

    frame_header_t out;

    // 1. Buffer too small
    assert(frame_header_decode(wire_bytes, RICO_HEADER_SIZE - 1, &out) == RICO_PROTO_ERR_BUFFER_SMALL);

    // 2. Invalid magic
    wire_bytes[0] = 0x00;
    assert(frame_header_decode(wire_bytes, sizeof(wire_bytes), &out) == RICO_PROTO_ERR_INVALID_MAGIC);
    wire_bytes[0] = 0x52; // restore

    // 3. Bad version
    wire_bytes[4] = 99;
    assert(frame_header_decode(wire_bytes, sizeof(wire_bytes), &out) == RICO_PROTO_ERR_BAD_VERSION);
    wire_bytes[4] = 3; // restore

    // 4. Payload too large (> 16 MB boundary)
    // 16 MB + 1 = 16777217 (0x01000001)
    wire_bytes[16] = 0x01;
    wire_bytes[17] = 0x00;
    wire_bytes[18] = 0x00;
    wire_bytes[19] = 0x01;
    assert(frame_header_decode(wire_bytes, sizeof(wire_bytes), &out) == RICO_PROTO_ERR_PAYLOAD_LIMIT);

    printf("    ✓ Fail-closed header validation strictly verified.\n");
}

static void test_streaming_parser_with_arena(void) {
    printf("  [TEST] Streaming frame chunk accumulator & arena allocation...\n");

    // Build frame
    frame_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = RICO_PROTO_MAGIC;
    hdr.version = RICO_PROTO_VERSION;
    hdr.frame_type = FRAME_EVIDENCE_STREAM;
    hdr.flags = FLAG_ENCRYPTED;
    hdr.sequence_number = 100;
    const char *payload_text = "{\"test_evidence\":\"system_probe_status_ok\"}";
    hdr.payload_length = (uint32_t)strlen(payload_text);

    uint8_t tag[RICO_AEAD_TAG_SIZE] = {
        0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x11,0x22,
        0x33,0x44,0x55,0x66,0x77,0x88,0x99,0x00
    };

    uint8_t serialized_frame[1024];
    size_t written = 0;
    assert(frame_serialize_full(&hdr, (const uint8_t*)payload_text, tag,
                                serialized_frame, sizeof(serialized_frame), &written) == RICO_PROTO_OK);
    assert(written == RICO_HEADER_SIZE + hdr.payload_length + RICO_AEAD_TAG_SIZE);

    // Setup arena
    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 64 * 1024) == true);

    // Setup streaming buffer
    uint8_t stream_storage[2048];
    frame_stream_buf_t sb;
    frame_stream_buf_init(&sb, stream_storage, sizeof(stream_storage));

    frame_t parsed;
    size_t consumed = 0;

    // Chunked feeding: Feed in 3 pieces
    size_t chunk1_size = 15;
    size_t chunk2_size = 25;
    size_t chunk3_size = written - chunk1_size - chunk2_size;

    // Piece 1 (15 bytes - less than 32-byte header)
    assert(frame_stream_buf_append(&sb, serialized_frame, chunk1_size) == RICO_PROTO_OK);
    assert(frame_parse_stream(&sb, &arena, &parsed, &consumed) == RICO_PROTO_ERR_MORE_DATA);

    // Piece 2 (25 bytes - total 40 bytes: header present, but incomplete payload)
    assert(frame_stream_buf_append(&sb, serialized_frame + chunk1_size, chunk2_size) == RICO_PROTO_OK);
    assert(frame_parse_stream(&sb, &arena, &parsed, &consumed) == RICO_PROTO_ERR_MORE_DATA);

    // Piece 3 (Remaining bytes - full frame available)
    assert(frame_stream_buf_append(&sb, serialized_frame + chunk1_size + chunk2_size, chunk3_size) == RICO_PROTO_OK);
    assert(frame_parse_stream(&sb, &arena, &parsed, &consumed) == RICO_PROTO_OK);
    assert(consumed == written);

    // Verify parsed frame
    assert(parsed.header.frame_type == FRAME_EVIDENCE_STREAM);
    assert(parsed.header.sequence_number == 100);
    assert(parsed.payload_len == hdr.payload_length);
    assert(memcmp(parsed.payload, payload_text, parsed.payload_len) == 0);
    assert(memcmp(parsed.tag, tag, RICO_AEAD_TAG_SIZE) == 0);

    // Consume and ensure buffer is drained
    frame_stream_buf_consume(&sb, consumed);
    assert(sb.size == 0);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ Chunked streaming frame assembly and arena allocation verified.\n");
}

static void test_back_to_back_frames_in_stream(void) {
    printf("  [TEST] Multiple back-to-back frames in TCP stream...\n");

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 64 * 1024) == true);

    uint8_t storage[2048];
    frame_stream_buf_t sb;
    frame_stream_buf_init(&sb, storage, sizeof(storage));

    // Frame 1
    frame_header_t hdr1;
    memset(&hdr1, 0, sizeof(hdr1));
    hdr1.magic = RICO_PROTO_MAGIC;
    hdr1.version = RICO_PROTO_VERSION;
    hdr1.frame_type = FRAME_HEARTBEAT;
    hdr1.sequence_number = 1;
    hdr1.payload_length = 4;
    uint8_t tag1[16] = {1, 1, 1, 1};
    uint8_t p1[4] = {'p', 'i', 'n', 'g'};

    uint8_t f1_buf[256];
    size_t f1_len = 0;
    assert(frame_serialize_full(&hdr1, p1, tag1, f1_buf, sizeof(f1_buf), &f1_len) == RICO_PROTO_OK);

    // Frame 2
    frame_header_t hdr2;
    memset(&hdr2, 0, sizeof(hdr2));
    hdr2.magic = RICO_PROTO_MAGIC;
    hdr2.version = RICO_PROTO_VERSION;
    hdr2.frame_type = FRAME_HEARTBEAT_ACK;
    hdr2.sequence_number = 2;
    hdr2.payload_length = 4;
    uint8_t tag2[16] = {2, 2, 2, 2};
    uint8_t p2[4] = {'p', 'o', 'n', 'g'};

    uint8_t f2_buf[256];
    size_t f2_len = 0;
    assert(frame_serialize_full(&hdr2, p2, tag2, f2_buf, sizeof(f2_buf), &f2_len) == RICO_PROTO_OK);

    // Append both frames into the stream buffer simultaneously
    assert(frame_stream_buf_append(&sb, f1_buf, f1_len) == RICO_PROTO_OK);
    assert(frame_stream_buf_append(&sb, f2_buf, f2_len) == RICO_PROTO_OK);
    assert(sb.size == f1_len + f2_len);

    // Parse frame 1
    frame_t parsed1;
    size_t c1 = 0;
    assert(frame_parse_stream(&sb, &arena, &parsed1, &c1) == RICO_PROTO_OK);
    assert(c1 == f1_len);
    assert(parsed1.header.frame_type == FRAME_HEARTBEAT);
    assert(memcmp(parsed1.payload, p1, 4) == 0);
    frame_stream_buf_consume(&sb, c1);
    assert(sb.size == f2_len);

    // Parse frame 2
    frame_t parsed2;
    size_t c2 = 0;
    assert(frame_parse_stream(&sb, &arena, &parsed2, &c2) == RICO_PROTO_OK);
    assert(c2 == f2_len);
    assert(parsed2.header.frame_type == FRAME_HEARTBEAT_ACK);
    assert(memcmp(parsed2.payload, p2, 4) == 0);
    frame_stream_buf_consume(&sb, c2);
    assert(sb.size == 0);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ Multiple consecutive stream frames parsed correctly.\n");
}

static void test_arena_oom_boundary(void) {
    printf("  [TEST] Arena capacity boundary enforcement...\n");

    // Very small arena of 32 bytes
    memory_arena_t small_arena;
    assert(arena_init_dynamic(&small_arena, 32) == true);

    frame_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = RICO_PROTO_MAGIC;
    hdr.version = RICO_PROTO_VERSION;
    hdr.frame_type = FRAME_TASK_ASSIGN;
    hdr.payload_length = 256; // Exceeds 32-byte arena

    uint8_t payload[256] = {0};
    uint8_t tag[16] = {0};
    uint8_t wire[512];
    size_t wire_len = 0;
    assert(frame_serialize_full(&hdr, payload, tag, wire, sizeof(wire), &wire_len) == RICO_PROTO_OK);

    frame_stream_buf_t sb;
    uint8_t sb_mem[512];
    frame_stream_buf_init(&sb, sb_mem, sizeof(sb_mem));
    assert(frame_stream_buf_append(&sb, wire, wire_len) == RICO_PROTO_OK);

    frame_t parsed;
    size_t consumed = 0;
    assert(frame_parse_stream(&sb, &small_arena, &parsed, &consumed) == RICO_PROTO_ERR_ARENA_OOM);

    arena_destroy_and_wipe(&small_arena);
    printf("    ✓ Arena out-of-memory error correctly reported.\n");
}

static void test_frame_header_serialize_aad(void) {
    printf("  [TEST] 20-byte binary header AAD serialization...\n");

    frame_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = RICO_PROTO_MAGIC;
    hdr.version = RICO_PROTO_VERSION;
    hdr.frame_type = FRAME_TASK_ASSIGN;
    hdr.flags = FLAG_ENCRYPTED | FLAG_LAST_CHUNK;
    hdr.reserved = 0;
    hdr.stream_id = 0x1234;
    hdr.padding = 0;
    hdr.sequence_number = 0x0ABCDEF0;
    hdr.payload_length = 512;
    for (int i = 0; i < 12; i++) hdr.nonce[i] = (uint8_t)(i + 1);

    uint8_t aad[RICO_AAD_SIZE];
    assert(frame_header_serialize_aad(NULL, aad, sizeof(aad)) == RICO_PROTO_ERR_NULL_PTR);
    assert(frame_header_serialize_aad(&hdr, NULL, sizeof(aad)) == RICO_PROTO_ERR_NULL_PTR);
    assert(frame_header_serialize_aad(&hdr, aad, RICO_AAD_SIZE - 1) == RICO_PROTO_ERR_BUFFER_SMALL);

    assert(frame_header_serialize_aad(&hdr, aad, sizeof(aad)) == RICO_PROTO_OK);

    // Verify against full header encode
    uint8_t wire_bytes[RICO_HEADER_SIZE];
    assert(frame_header_encode(&hdr, wire_bytes, sizeof(wire_bytes)) == RICO_PROTO_OK);

    // First 20 bytes of wire_bytes must exactly equal aad
    assert(memcmp(wire_bytes, aad, RICO_AAD_SIZE) == 0);

    // Big-Endian verification
    assert(aad[0] == 0x52 && aad[1] == 0x49 && aad[2] == 0x43 && aad[3] == 0x4F);
    assert(aad[4] == RICO_PROTO_VERSION);
    assert(aad[5] == FRAME_TASK_ASSIGN);
    assert(aad[6] == (FLAG_ENCRYPTED | FLAG_LAST_CHUNK));
    assert(aad[7] == 0);
    assert(aad[8] == 0x12 && aad[9] == 0x34);
    assert(aad[10] == 0 && aad[11] == 0);
    assert(aad[12] == 0x0A && aad[13] == 0xBC && aad[14] == 0xDE && aad[15] == 0xF0);
    assert(aad[16] == 0x00 && aad[17] == 0x00 && aad[18] == 0x02 && aad[19] == 0x00);

    printf("    ✓ 20-byte binary header AAD serialization verified.\n");
}

int main(void) {
    printf("[RUNNER TEST] Running protocol and anti-replay tests...\n");
    test_replay_window_and_nonce();
    test_rfc6479_sliding_window_comprehensive();
    test_header_encode_decode_zerocopy();
    test_frame_header_serialize_aad();
    test_header_validation_errors();
    test_streaming_parser_with_arena();
    test_back_to_back_frames_in_stream();
    test_arena_oom_boundary();
    printf("  ✓ All protocol, anti-replay, and streaming framing tests passed successfully.\n");
    return 0;
}
