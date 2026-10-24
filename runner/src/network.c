#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "network.h"
#include "hal/rico_hal_net.h"

#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>

/* ============================================================================
 * Düşük Seviyeli Zaman Aşımı Yönetimli I/O Transferleri
 * ============================================================================ */

int runner_socket_send_all(int fd, const uint8_t *data, size_t len, int timeout_ms) {
    (void)timeout_ms;
    if (fd < 0 || !data) return RICO_NET_ERR_INVALID_ARG;
    if (len == 0) return RICO_NET_OK;

    int rc = rico_hal_socket_send((rico_socket_t)fd, data, len);
    if (rc != 0) {
        return RICO_NET_ERR_SEND;
    }
    return RICO_NET_OK;
}

int runner_socket_recv_all(int fd, uint8_t *buf, size_t len, int timeout_ms) {
    (void)timeout_ms;
    if (fd < 0 || !buf) return RICO_NET_ERR_INVALID_ARG;
    if (len == 0) return RICO_NET_OK;

    int rc = rico_hal_socket_recv((rico_socket_t)fd, buf, len);
    if (rc != 0) {
        return RICO_NET_ERR_RECV;
    }
    return RICO_NET_OK;
}

/* ============================================================================
 * TCP Soket Yaşam Döngüsü & HAL Bağlantısı
 * ============================================================================ */

int runner_socket_connect(const char *host, uint16_t port, int timeout_ms) {
    if (!host || port == 0) return RICO_NET_ERR_INVALID_ARG;

    uint32_t t_ms = (timeout_ms > 0) ? (uint32_t)timeout_ms : RICO_DEFAULT_NET_TIMEOUT_MS;
    rico_socket_t s = rico_hal_socket_connect(host, port, t_ms);
    if (s == RICO_INVALID_SOCKET) {
        return RICO_NET_ERR_CONNECT;
    }
    return (int)s;
}

void runner_socket_close(int fd) {
    if (fd >= 0) {
        rico_hal_socket_close((rico_socket_t)fd);
    }
}

/* ============================================================================
 * Çerçeve Düzeyinde İkili İletişim Motoru
 * ============================================================================ */

int runner_socket_send_frame_timeout(int fd, const frame_header_t *hdr,
                                      const uint8_t *payload, const uint8_t *tag,
                                      int timeout_ms)
{
    if (fd < 0 || !hdr) return RICO_NET_ERR_INVALID_ARG;
    if (hdr->payload_length > 0 && !payload) return RICO_NET_ERR_INVALID_ARG;

    // 1. Başlığı 32-bayt Big-Endian olarak kodla
    uint8_t wire_hdr[RICO_HEADER_SIZE];
    int rc = frame_header_encode(hdr, wire_hdr, sizeof(wire_hdr));
    if (rc != RICO_PROTO_OK) return RICO_NET_ERR_FRAME_BAD;

    // 2. Başlığı gönder
    rc = runner_socket_send_all(fd, wire_hdr, RICO_HEADER_SIZE, timeout_ms);
    if (rc != RICO_NET_OK) return rc;

    // 3. Varsa yükü (payload) gönder
    if (hdr->payload_length > 0) {
        rc = runner_socket_send_all(fd, payload, hdr->payload_length, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    }

    // 4. 16-baytlık Poly1305 AEAD etiketini gönder (Yalnızca FLAG_ENCRYPTED bayrağı set edilmişse)
    if ((hdr->flags & FLAG_ENCRYPTED) != 0) {
        uint8_t zero_tag[RICO_AEAD_TAG_SIZE] = {0};
        const uint8_t *tag_to_send = tag ? tag : zero_tag;
        rc = runner_socket_send_all(fd, tag_to_send, RICO_AEAD_TAG_SIZE, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    }

    return RICO_NET_OK;
}

int runner_socket_send_frame(int fd, const frame_header_t *hdr,
                              const uint8_t *payload, const uint8_t *tag)
{
    return runner_socket_send_frame_timeout(fd, hdr, payload, tag, RICO_DEFAULT_NET_TIMEOUT_MS);
}

int runner_socket_recv_frame(int fd, frame_header_t *hdr,
                              uint8_t *payload_buf, size_t max_payload,
                              uint8_t *tag_buf, int timeout_ms)
{
    if (fd < 0 || !hdr) return RICO_NET_ERR_INVALID_ARG;

    // 1. 32-baytlık ikili başlığı oku
    uint8_t wire_hdr[RICO_HEADER_SIZE];
    int rc = runner_socket_recv_all(fd, wire_hdr, RICO_HEADER_SIZE, timeout_ms);
    if (rc != RICO_NET_OK) return rc;

    // 2. Başlığı doğrula ve ayrıştır (Zero-Copy)
    rc = frame_header_decode(wire_hdr, sizeof(wire_hdr), hdr);
    if (rc != RICO_PROTO_OK) return RICO_NET_ERR_FRAME_BAD;

    // 3. Yük boyut denetimi
    if (hdr->payload_length > max_payload) {
        return RICO_NET_ERR_BUFFER_OOM;
    }

    // 4. Varsa yükü oku
    if (hdr->payload_length > 0) {
        if (!payload_buf) return RICO_NET_ERR_INVALID_ARG;
        rc = runner_socket_recv_all(fd, payload_buf, hdr->payload_length, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    }

    // 5. 16-baytlık Poly1305 etiketini oku (Yalnızca FLAG_ENCRYPTED bayrağı set edilmişse)
    if ((hdr->flags & FLAG_ENCRYPTED) != 0) {
        uint8_t tag_local[RICO_AEAD_TAG_SIZE];
        uint8_t *tag_dest = tag_buf ? tag_buf : tag_local;
        rc = runner_socket_recv_all(fd, tag_dest, RICO_AEAD_TAG_SIZE, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    } else if (tag_buf) {
        memset(tag_buf, 0, RICO_AEAD_TAG_SIZE);
    }

    return RICO_NET_OK;
}

int runner_socket_recv_frame_arena(int fd, frame_t *frame_out,
                                    memory_arena_t *arena, int timeout_ms)
{
    if (fd < 0 || !frame_out) return RICO_NET_ERR_INVALID_ARG;

    // 1. Başlığı oku
    uint8_t wire_hdr[RICO_HEADER_SIZE];
    int rc = runner_socket_recv_all(fd, wire_hdr, RICO_HEADER_SIZE, timeout_ms);
    if (rc != RICO_NET_OK) return rc;

    rc = frame_header_decode(wire_hdr, sizeof(wire_hdr), &frame_out->header);
    if (rc != RICO_PROTO_OK) return RICO_NET_ERR_FRAME_BAD;

    // 2. Arena üzerinden bellek tahsis et
    uint32_t plen = frame_out->header.payload_length;
    frame_out->payload_len = plen;

    if (plen > 0) {
        if (!arena) return RICO_NET_ERR_INVALID_ARG;
        frame_out->payload = (uint8_t *)arena_alloc(arena, plen);
        if (!frame_out->payload) return RICO_NET_ERR_BUFFER_OOM;

        rc = runner_socket_recv_all(fd, frame_out->payload, plen, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    } else {
        frame_out->payload = NULL;
    }

    // 3. AEAD etiketini oku (Yalnızca FLAG_ENCRYPTED bayrağı set edilmişse)
    if ((frame_out->header.flags & FLAG_ENCRYPTED) != 0) {
        rc = runner_socket_recv_all(fd, frame_out->tag, RICO_AEAD_TAG_SIZE, timeout_ms);
        if (rc != RICO_NET_OK) return rc;
    } else {
        memset(frame_out->tag, 0, RICO_AEAD_TAG_SIZE);
    }

    return RICO_NET_OK;
}
