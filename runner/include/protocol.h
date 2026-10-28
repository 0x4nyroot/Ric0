#ifndef RUNNER_PROTOCOL_H
#define RUNNER_PROTOCOL_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "arena.h"

#define RICO_PROTO_MAGIC         0x5249434F // "RICO"
#define RICO_PROTO_VERSION       3
#define RICO_HEADER_SIZE         32
#define RICO_AEAD_NONCE_SIZE     12
#define RICO_AEAD_TAG_SIZE       16
#define RICO_AAD_SIZE            20
#define RICO_MAX_PAYLOAD_SIZE    (16 * 1024 * 1024) // 16 MB azami sınır
#define RICO_TOTAL_FRAME_OVERHEAD (RICO_HEADER_SIZE + RICO_AEAD_TAG_SIZE) // 48 bayt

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

    FRAME_SCOPE_REVOKE_ACK     = 0x1E,
    FRAME_SCOPE_REVOKE         = 0x1F,

    FRAME_EVIDENCE_STREAM      = 0x20,
    FRAME_EVIDENCE_ACK         = 0x21,

    FRAME_CLEANUP_ORDER        = 0x30,
    FRAME_CLEANUP_ACK          = 0x31,

    FRAME_HEARTBEAT            = 0x40,
    FRAME_HEARTBEAT_ACK        = 0x41,
    FRAME_ABORT_EMERGENCY      = 0xFE,
    FRAME_TERMINATE            = 0xFF
} frame_type_t;

typedef enum {
    RICO_PROTO_OK                =  0,
    RICO_PROTO_ERR_MORE_DATA     =  1, // Akışta henüz yeterli veri yok
    RICO_PROTO_ERR_NULL_PTR      = -1,
    RICO_PROTO_ERR_BUFFER_SMALL  = -2,
    RICO_PROTO_ERR_INVALID_MAGIC = -3,
    RICO_PROTO_ERR_BAD_VERSION   = -4,
    RICO_PROTO_ERR_PAYLOAD_LIMIT = -5, // > 16 MB
    RICO_PROTO_ERR_ARENA_OOM     = -6  // Arena yetersiz
} proto_status_t;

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

/*
 * Çözümlenmiş Tam Çerçeve (Parsed Frame)
 */
typedef struct {
    frame_header_t header;
    uint8_t       *payload;
    uint32_t       payload_len;
    uint8_t        tag[RICO_AEAD_TAG_SIZE];
} frame_t;

/*
 * Akış Tamponu (Streaming Frame Buffer)
 */
typedef struct {
    uint8_t *buffer;
    size_t   capacity;
    size_t   size;
} frame_stream_buf_t;

/*
 * Replay Koruması (RFC 6479)
 */
#define REPLAY_WINDOW_SIZE 64

typedef struct {
    uint32_t last_seq;
    uint64_t window_bitmap;
    bool     initialized;
} replay_window_t;

void replay_window_init(replay_window_t *w);
bool replay_check_and_update(replay_window_t *w, uint32_t seq);

/*
 * RFC 8439 Deterministik Nonce Yapımı
 */
void construct_rfc8439_nonce(uint8_t nonce_out[12], uint32_t stream_id, bool is_runner, uint64_t packet_counter);

/*
 * Başlık Doğrulama, Sıralama ve Zero-Copy Ayrıştırma
 */
int frame_header_validate(const frame_header_t *hdr);
int frame_header_encode(const frame_header_t *hdr, uint8_t *buf_out, size_t buf_len);
int frame_header_decode(const uint8_t *raw_buf, size_t raw_len, frame_header_t *hdr_out);
int frame_header_serialize_aad(const frame_header_t *hdr, uint8_t *aad_out, size_t aad_len);

/*
 * Tam Çerçeve Serileştirme
 */
int frame_serialize_full(const frame_header_t *hdr,
                         const uint8_t *payload,
                         const uint8_t tag[RICO_AEAD_TAG_SIZE],
                         uint8_t *out_buf,
                         size_t out_buf_len,
                         size_t *written_len);

/*
 * Akış Tamponu Yönetimi (Streaming Buffer Management)
 */
void frame_stream_buf_init(frame_stream_buf_t *sb, uint8_t *storage, size_t capacity);
int  frame_stream_buf_append(frame_stream_buf_t *sb, const uint8_t *incoming, size_t len);
void frame_stream_buf_consume(frame_stream_buf_t *sb, size_t bytes_consumed);
void frame_stream_buf_reset(frame_stream_buf_t *sb);

/*
 * Arena Tabanlı Akış Çerçeve Çözümleme (Streaming Parser with Memory Arena)
 */
int frame_parse_stream(const frame_stream_buf_t *sb,
                       memory_arena_t *arena,
                       frame_t *frame_out,
                       size_t *consumed_bytes);

int frame_parse_direct(const uint8_t *buf, size_t buf_len,
                       memory_arena_t *arena,
                       frame_t *frame_out,
                       size_t *consumed_bytes);

#endif // RUNNER_PROTOCOL_H
