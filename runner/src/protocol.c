#include "protocol.h"
#include <string.h>

/* ============================================================================
 * Portatif Big-Endian Ağ Bayt Dönüştürücüleri
 * ============================================================================ */

static inline uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline uint16_t read_be16(const uint8_t *p) {
    return ((uint16_t)p[0] << 8) | ((uint16_t)p[1]);
}

static inline void write_be32(uint8_t *p, uint32_t val) {
    p[0] = (uint8_t)((val >> 24) & 0xFF);
    p[1] = (uint8_t)((val >> 16) & 0xFF);
    p[2] = (uint8_t)((val >> 8)  & 0xFF);
    p[3] = (uint8_t)(val & 0xFF);
}

static inline void write_be16(uint8_t *p, uint16_t val) {
    p[0] = (uint8_t)((val >> 8) & 0xFF);
    p[1] = (uint8_t)(val & 0xFF);
}

/* ============================================================================
 * Replay Koruması (RFC 6479)
 * ============================================================================ */

void replay_window_init(replay_window_t *w) {
    if (!w) return;
    w->last_seq = 0;
    w->window_bitmap = 0;
    w->initialized = false;
}

bool replay_check_and_update(replay_window_t *w, uint32_t seq) {
    if (!w) return false;

    // First frame initialization (RFC 6479)
    if (!w->initialized) {
        w->last_seq = seq;
        w->window_bitmap = 1ULL;
        w->initialized = true;
        return true;
    }

    // Modulo 2^32 sliding window check (RFC 1982 / RFC 4303 / RFC 6479)
    // If diff is non-zero and less than 0x80000000U, the sequence number advanced forward.
    uint32_t diff = seq - w->last_seq;
    if (diff != 0 && diff < 0x80000000U) {
        if (diff < REPLAY_WINDOW_SIZE) {
            w->window_bitmap = (w->window_bitmap << diff) | 1ULL;
        } else {
            w->window_bitmap = 1ULL; // Large jump (> 64), reset window bitmap
        }
        w->last_seq = seq;
        return true;
    }

    // Packet is duplicate or lagging behind last_seq
    uint32_t behind_diff = w->last_seq - seq;
    if (behind_diff >= REPLAY_WINDOW_SIZE) {
        return false; // Lagging >= 64 frames (left of sliding window) -> Fail-Closed Drop
    }

    // Check if frame was previously received in sliding window bitmap
    if ((w->window_bitmap & (1ULL << behind_diff)) != 0) {
        return false; // Replayed frame detected -> Fail-Closed Drop
    }

    // Legitimate out-of-order frame arriving within sliding window
    w->window_bitmap |= (1ULL << behind_diff);
    return true;
}

/* ============================================================================
 * RFC 8439 Nonce Üretimi
 * ============================================================================ */

void construct_rfc8439_nonce(uint8_t nonce_out[12], uint32_t stream_id, bool is_runner, uint64_t packet_counter) {
    if (!nonce_out) return;

    // Bytes 0..3: Stream ID with MSB representing sender role (0=CP, 1=Runner)
    uint32_t stream_field = (stream_id & 0x7FFFFFFF);
    if (is_runner) {
        stream_field |= 0x80000000;
    }

    write_be32(nonce_out, stream_field);

    // Bytes 4..11: 64-bit monotonic packet counter (Big Endian)
    for (int i = 0; i < 8; i++) {
        nonce_out[4 + i] = (uint8_t)((packet_counter >> (56 - i * 8)) & 0xFF);
    }
}

/* ============================================================================
 * Başlık Doğrulama ve Zero-Copy Ayrıştırma
 * ============================================================================ */

int frame_header_validate(const frame_header_t *hdr) {
    if (!hdr) return RICO_PROTO_ERR_NULL_PTR;
    if (hdr->magic != RICO_PROTO_MAGIC) return RICO_PROTO_ERR_INVALID_MAGIC;
    if (hdr->version != RICO_PROTO_VERSION) return RICO_PROTO_ERR_BAD_VERSION;
    if (hdr->payload_length > RICO_MAX_PAYLOAD_SIZE) return RICO_PROTO_ERR_PAYLOAD_LIMIT;
    return RICO_PROTO_OK;
}

int frame_header_encode(const frame_header_t *hdr, uint8_t *buf_out, size_t buf_len) {
    if (!hdr || !buf_out) return RICO_PROTO_ERR_NULL_PTR;
    if (buf_len < RICO_HEADER_SIZE) return RICO_PROTO_ERR_BUFFER_SMALL;

    int rc = frame_header_validate(hdr);
    if (rc != RICO_PROTO_OK) return rc;

    write_be32(buf_out + 0, hdr->magic);
    buf_out[4] = hdr->version;
    buf_out[5] = hdr->frame_type;
    buf_out[6] = hdr->flags;
    buf_out[7] = hdr->reserved;
    write_be16(buf_out + 8, hdr->stream_id);
    write_be16(buf_out + 10, hdr->padding);
    write_be32(buf_out + 12, hdr->sequence_number);
    write_be32(buf_out + 16, hdr->payload_length);
    memcpy(buf_out + 20, hdr->nonce, RICO_AEAD_NONCE_SIZE);

    return RICO_PROTO_OK;
}

int frame_header_serialize_aad(const frame_header_t *hdr, uint8_t *aad_out, size_t aad_len) {
    if (!hdr || !aad_out) return RICO_PROTO_ERR_NULL_PTR;
    if (aad_len < RICO_AAD_SIZE) return RICO_PROTO_ERR_BUFFER_SMALL;

    int rc = frame_header_validate(hdr);
    if (rc != RICO_PROTO_OK) return rc;

    write_be32(aad_out + 0, hdr->magic);
    aad_out[4] = hdr->version;
    aad_out[5] = hdr->frame_type;
    aad_out[6] = hdr->flags;
    aad_out[7] = hdr->reserved;
    write_be16(aad_out + 8, hdr->stream_id);
    write_be16(aad_out + 10, hdr->padding);
    write_be32(aad_out + 12, hdr->sequence_number);
    write_be32(aad_out + 16, hdr->payload_length);

    return RICO_PROTO_OK;
}

int frame_header_decode(const uint8_t *raw_buf, size_t raw_len, frame_header_t *hdr_out) {
    if (!raw_buf || !hdr_out) return RICO_PROTO_ERR_NULL_PTR;
    if (raw_len < RICO_HEADER_SIZE) return RICO_PROTO_ERR_BUFFER_SMALL;

    uint32_t magic = read_be32(raw_buf + 0);
    if (magic != RICO_PROTO_MAGIC) {
        return RICO_PROTO_ERR_INVALID_MAGIC;
    }

    uint8_t version = raw_buf[4];
    if (version != RICO_PROTO_VERSION) {
        return RICO_PROTO_ERR_BAD_VERSION;
    }

    uint32_t payload_len = read_be32(raw_buf + 16);
    if (payload_len > RICO_MAX_PAYLOAD_SIZE) {
        return RICO_PROTO_ERR_PAYLOAD_LIMIT;
    }

    hdr_out->magic           = magic;
    hdr_out->version         = version;
    hdr_out->frame_type      = raw_buf[5];
    hdr_out->flags           = raw_buf[6];
    hdr_out->reserved        = raw_buf[7];
    hdr_out->stream_id       = read_be16(raw_buf + 8);
    hdr_out->padding         = read_be16(raw_buf + 10);
    hdr_out->sequence_number = read_be32(raw_buf + 12);
    hdr_out->payload_length  = payload_len;
    memcpy(hdr_out->nonce, raw_buf + 20, RICO_AEAD_NONCE_SIZE);

    return RICO_PROTO_OK;
}

/* ============================================================================
 * Tam Çerçeve Serileştirme
 * ============================================================================ */

int frame_serialize_full(const frame_header_t *hdr,
                         const uint8_t *payload,
                         const uint8_t tag[RICO_AEAD_TAG_SIZE],
                         uint8_t *out_buf,
                         size_t out_buf_len,
                         size_t *written_len)
{
    if (!hdr || !out_buf) return RICO_PROTO_ERR_NULL_PTR;
    if (hdr->payload_length > 0 && !payload) return RICO_PROTO_ERR_NULL_PTR;

    size_t total_size = (size_t)RICO_HEADER_SIZE + hdr->payload_length + RICO_AEAD_TAG_SIZE;
    if (out_buf_len < total_size) return RICO_PROTO_ERR_BUFFER_SMALL;

    int rc = frame_header_encode(hdr, out_buf, RICO_HEADER_SIZE);
    if (rc != RICO_PROTO_OK) return rc;

    if (hdr->payload_length > 0) {
        memcpy(out_buf + RICO_HEADER_SIZE, payload, hdr->payload_length);
    }
    if (tag) {
        memcpy(out_buf + RICO_HEADER_SIZE + hdr->payload_length, tag, RICO_AEAD_TAG_SIZE);
    } else {
        memset(out_buf + RICO_HEADER_SIZE + hdr->payload_length, 0, RICO_AEAD_TAG_SIZE);
    }

    if (written_len) {
        *written_len = total_size;
    }
    return RICO_PROTO_OK;
}

/* ============================================================================
 * Akış Tamponu Yönetimi (Streaming Buffer Management)
 * ============================================================================ */

void frame_stream_buf_init(frame_stream_buf_t *sb, uint8_t *storage, size_t capacity) {
    if (!sb) return;
    sb->buffer = storage;
    sb->capacity = capacity;
    sb->size = 0;
}

int frame_stream_buf_append(frame_stream_buf_t *sb, const uint8_t *incoming, size_t len) {
    if (!sb || !sb->buffer || !incoming) return RICO_PROTO_ERR_NULL_PTR;
    if (len == 0) return RICO_PROTO_OK;
    if (len > sb->capacity - sb->size) {
        return RICO_PROTO_ERR_BUFFER_SMALL;
    }
    memcpy(sb->buffer + sb->size, incoming, len);
    sb->size += len;
    return RICO_PROTO_OK;
}

void frame_stream_buf_consume(frame_stream_buf_t *sb, size_t bytes_consumed) {
    if (!sb || bytes_consumed == 0) return;
    if (bytes_consumed >= sb->size) {
        sb->size = 0;
        return;
    }
    memmove(sb->buffer, sb->buffer + bytes_consumed, sb->size - bytes_consumed);
    sb->size -= bytes_consumed;
}

void frame_stream_buf_reset(frame_stream_buf_t *sb) {
    if (!sb) return;
    sb->size = 0;
}

/* ============================================================================
 * Arena Tabanlı Akış Çözümleme Motoru
 * ============================================================================ */

int frame_parse_stream(const frame_stream_buf_t *sb,
                       memory_arena_t *arena,
                       frame_t *frame_out,
                       size_t *consumed_bytes)
{
    if (!sb || !sb->buffer || !frame_out) return RICO_PROTO_ERR_NULL_PTR;
    if (sb->size < RICO_HEADER_SIZE) {
        return RICO_PROTO_ERR_MORE_DATA;
    }

    int rc = frame_header_decode(sb->buffer, sb->size, &frame_out->header);
    if (rc != RICO_PROTO_OK) {
        return rc;
    }

    size_t total_needed = (size_t)RICO_HEADER_SIZE + frame_out->header.payload_length + RICO_AEAD_TAG_SIZE;
    if (sb->size < total_needed) {
        return RICO_PROTO_ERR_MORE_DATA;
    }

    uint32_t payload_len = frame_out->header.payload_length;
    if (payload_len > 0) {
        if (arena) {
            frame_out->payload = (uint8_t *)arena_alloc(arena, payload_len);
            if (!frame_out->payload) {
                return RICO_PROTO_ERR_ARENA_OOM;
            }
            memcpy(frame_out->payload, sb->buffer + RICO_HEADER_SIZE, payload_len);
        } else {
            frame_out->payload = sb->buffer + RICO_HEADER_SIZE;
        }
    } else {
        frame_out->payload = NULL;
    }

    frame_out->payload_len = payload_len;
    memcpy(frame_out->tag, sb->buffer + RICO_HEADER_SIZE + payload_len, RICO_AEAD_TAG_SIZE);

    if (consumed_bytes) {
        *consumed_bytes = total_needed;
    }
    return RICO_PROTO_OK;
}

int frame_parse_direct(const uint8_t *buf, size_t buf_len,
                       memory_arena_t *arena,
                       frame_t *frame_out,
                       size_t *consumed_bytes)
{
    if (!buf || !frame_out) return RICO_PROTO_ERR_NULL_PTR;
    if (buf_len < RICO_HEADER_SIZE) return RICO_PROTO_ERR_MORE_DATA;

    int rc = frame_header_decode(buf, buf_len, &frame_out->header);
    if (rc != RICO_PROTO_OK) return rc;

    size_t total_needed = (size_t)RICO_HEADER_SIZE + frame_out->header.payload_length + RICO_AEAD_TAG_SIZE;
    if (buf_len < total_needed) return RICO_PROTO_ERR_MORE_DATA;

    uint32_t payload_len = frame_out->header.payload_length;
    if (payload_len > 0) {
        if (arena) {
            frame_out->payload = (uint8_t *)arena_alloc(arena, payload_len);
            if (!frame_out->payload) return RICO_PROTO_ERR_ARENA_OOM;
            memcpy(frame_out->payload, buf + RICO_HEADER_SIZE, payload_len);
        } else {
            frame_out->payload = (uint8_t *)(buf + RICO_HEADER_SIZE);
        }
    } else {
        frame_out->payload = NULL;
    }

    frame_out->payload_len = payload_len;
    memcpy(frame_out->tag, buf + RICO_HEADER_SIZE + payload_len, RICO_AEAD_TAG_SIZE);

    if (consumed_bytes) {
        *consumed_bytes = total_needed;
    }
    return RICO_PROTO_OK;
}
