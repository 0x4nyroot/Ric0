#include "protocol.h"
#include <string.h>
#include <arpa/inet.h>
#include <zlib.h>
#include <stdlib.h>

/* CRC32 hesaplama — zlib wrapper */
static uint32_t calculate_crc32(const uint8_t *data, size_t data_len)
{
    return crc32(0L, data, data_len);
}

/*
 * rshell_serialize — Header + Payload'ı ağ formatına çevir
 *
 * Çıktı formatı (out_buf):
 *   [magic:2][version:2][type:2][length:4][sequence:4][crc32:4][payload:length]
 *
 * CRC32, checksum alanı sıfırlanmış halde tüm paket üzerinden hesaplanır.
 */
int rshell_serialize(const rshell_header_t *header, const uint8_t *payload,
                     uint8_t *out_buf, size_t *out_len)
{
    if (!header || !out_buf) return -1;

    size_t total_len = sizeof(rshell_header_t) + header->length;
    if (out_len) *out_len = total_len;

    uint8_t *ptr = out_buf;

    /* Header alanlarını network byte order ile yaz */
    uint16_t magic_be = htons(header->magic);
    memcpy(ptr, &magic_be, 2); ptr += 2;

    uint16_t version_be = htons(header->version);
    memcpy(ptr, &version_be, 2); ptr += 2;

    uint16_t type_be = htons(header->type);
    memcpy(ptr, &type_be, 2); ptr += 2;

    uint32_t len_be = htonl(header->length);
    memcpy(ptr, &len_be, 4); ptr += 4;

    uint32_t seq_be = htonl(header->sequence);
    memcpy(ptr, &seq_be, 4); ptr += 4;

    /* CRC alanını geçici olarak sıfır yaz (sonra hesaplanacak) */
    uint32_t crc_be = 0;
    memcpy(ptr, &crc_be, 4); ptr += 4;

    /* Payload'ı buffer'a kopyala */
    if (payload && header->length > 0) {
        memcpy(ptr, payload, header->length);
    }

    /*
     * CRC32 hesapla: tüm buffer üzerinde (checksum alanı sıfırlanmış halde)
     * Checksum offset = magic(2) + version(2) + type(2) + length(4) + sequence(4) = 14
     */
    uint32_t crc = calculate_crc32(out_buf, total_len);
    uint32_t crc_be_final = htonl(crc);
    memcpy(out_buf + 14, &crc_be_final, 4);

    return 0;
}

/*
 * rshell_deserialize — Ağ buffer'ından Header + Payload çıkar
 *
 * Dönüş değerleri:
 *   0  = Başarılı
 *  -1  = Geçersiz parametre
 *  -2  = Geçersiz magic bytes
 *  -3  = Geçersiz protokol versiyonu
 *  -4  = Buffer çok küçük (payload eksik)
 *  -5  = Bellek ayırma hatası (CRC temp buffer)
 *  -6  = CRC32 uyuşmazlığı (paket bozuk)
 *  -7  = Bellek ayırma hatası (payload)
 */
int rshell_deserialize(const uint8_t *buffer, size_t buf_len,
                       rshell_header_t *out_header, uint8_t **out_payload)
{
    if (!buffer || !out_header || !out_payload || buf_len < sizeof(rshell_header_t))
        return -1;

    const uint8_t *ptr = buffer;

    /* Magic bytes kontrolü */
    uint16_t magic;
    memcpy(&magic, ptr, 2); magic = ntohs(magic); ptr += 2;
    if (magic != RSHELL_MAGIC) return -2;

    /* Versiyon kontrolü */
    uint16_t version;
    memcpy(&version, ptr, 2); version = ntohs(version); ptr += 2;
    if (version != PROTOCOL_VERSION) return -3;

    /* Paket tipi */
    uint16_t type;
    memcpy(&type, ptr, 2); type = ntohs(type); ptr += 2;

    /* Payload uzunluğu */
    uint32_t length;
    memcpy(&length, ptr, 4); length = ntohl(length); ptr += 4;

    /* Sequence numarası */
    uint32_t sequence;
    memcpy(&sequence, ptr, 4); sequence = ntohl(sequence); ptr += 4;

    /* CRC32 (alınan) */
    uint32_t recv_crc;
    memcpy(&recv_crc, ptr, 4); recv_crc = ntohl(recv_crc); ptr += 4;

    /* Toplam paket boyutunu kontrol et */
    size_t total_pkt_size = sizeof(rshell_header_t) + length;
    if (buf_len < total_pkt_size) return -4;

    /* CRC doğrulaması: checksum alanını sıfırlayarak geçici kopya oluştur */
    uint8_t *temp_buf = malloc(total_pkt_size);
    if (!temp_buf) return -5;
    memcpy(temp_buf, buffer, total_pkt_size);
    memset(temp_buf + 14, 0, 4);  /* Checksum offset = 14 */
    uint32_t calc_crc = calculate_crc32(temp_buf, total_pkt_size);
    free(temp_buf);

    if (calc_crc != recv_crc) return -6;

    /* Header'ı doldur */
    out_header->magic    = magic;
    out_header->version  = version;
    out_header->type     = type;
    out_header->length   = length;
    out_header->sequence = sequence;
    out_header->crc32    = recv_crc;

    /* Payload'ı ayır ve kopyala */
    if (length > 0) {
        *out_payload = malloc(length);
        if (!*out_payload) return -7;
        memcpy(*out_payload, ptr, length);
    } else {
        *out_payload = NULL;
    }

    return 0;
}