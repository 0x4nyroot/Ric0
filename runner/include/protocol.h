#ifndef RUNNER_PROTOCOL_H
#define RUNNER_PROTOCOL_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define RICO_PROTO_MAGIC 0x5249434F // "RICO"
#define RICO_PROTO_VERSION 3
#define RICO_HEADER_SIZE 32
#define RICO_AEAD_NONCE_SIZE 12
#define RICO_AEAD_TAG_SIZE 16

#define FLAG_COMPRESSED      0x01
#define FLAG_ENCRYPTED       0x02
#define FLAG_LAST_CHUNK      0x04
#define FLAG_EMERGENCY_ABORT 0x08

typedef enum {
    FRAME_HANDSHAKE_INIT       = 0x01,
    FRAME_HANDSHAKE_RESP       = 0x02,
    FRAME_SESSION_ESTABLISHED  = 0x03,

    FRAME_TASK_ASSIGN          = 0x10,
    FRAME_TASK_ACK             = 0x11,

    FRAME_EVIDENCE_STREAM      = 0x20,
    FRAME_EVIDENCE_ACK         = 0x21,

    FRAME_CLEANUP_ORDER        = 0x30,
    FRAME_CLEANUP_ACK          = 0x31,

    FRAME_HEARTBEAT            = 0x40,
    FRAME_HEARTBEAT_ACK        = 0x41,
    FRAME_ABORT_EMERGENCY      = 0xFE,
    FRAME_TERMINATE            = 0xFF
} frame_type_t;

#pragma pack(push, 1)
typedef struct {
    uint32_t magic;
    uint8_t  version;
    uint8_t  frame_type;
    uint8_t  flags;
    uint8_t  reserved;
    uint16_t stream_id;
    uint16_t padding;
    uint32_t sequence_number;
    uint32_t payload_length;
    uint8_t  nonce[RICO_AEAD_NONCE_SIZE];
} frame_header_t;
#pragma pack(pop)

#define REPLAY_WINDOW_SIZE 64

typedef struct {
    uint32_t last_seq;
    uint64_t window_bitmap;
    bool initialized;
} replay_window_t;

void replay_window_init(replay_window_t *w);
bool replay_check_and_update(replay_window_t *w, uint32_t seq);

void construct_rfc8439_nonce(uint8_t nonce_out[12], uint32_t stream_id, bool is_runner, uint64_t packet_counter);

#endif // RUNNER_PROTOCOL_H
