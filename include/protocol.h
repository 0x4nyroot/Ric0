#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>
#include <stddef.h>

/* Büyülü mühür (Magic Bytes) - Bizim paketimiz olduğunu anlamak için */
#define RSHELL_MAGIC 0x4748  /* 'G' ve 'H' harflerinin hex karşılığı */
#define PROTOCOL_VERSION 1

/* Paket Tipleri */
typedef enum {
    PKT_HANDSHAKE,      /* El sıkışma */
    PKT_KEY_EXCHANGE,   /* Anahtar değişimi (Aşama 3) */
    PKT_CMD_EXEC,       /* Komut çalıştır */
    PKT_CMD_RESULT,     /* Komut sonucu */
    PKT_FILE_UPLOAD,    /* Dosya yükle */
    PKT_FILE_DOWNLOAD,  /* Dosya indir */
    PKT_FILE_CHUNK,     /* Dosya parçası (Aşama 4) */
    PKT_HEARTBEAT,      /* Canlılık kontrolü */
    PKT_DISCONNECT      /* Bağlantı kes */
} rshell_pkt_t;

/*
 * Paket Header Yapısı (18 byte)
 *
 * #pragma pack(push, 1) → Compiler'a "bu değişkenlerin arasına
 * boşluk koyma, sıkıştır" der. Ağ üzerinden veri yollarken
 * her iki tarafın aynı byte layout'u görmesi için şart.
 *
 * Wire format:
 *   [magic:2][version:2][type:2][length:4][sequence:4][crc32:4]
 */
#pragma pack(push, 1)
typedef struct {
    uint16_t magic;     /* 0x4748 ('GH') — paket tanımlayıcı */
    uint16_t version;   /* Protokol versiyonu */
    uint16_t type;      /* rshell_pkt_t enum değeri */
    uint32_t length;    /* Payload uzunluğu (byte) */
    uint32_t sequence;  /* Sıra numarası */
    uint32_t crc32;     /* CRC32 checksum */
} rshell_header_t;
#pragma pack(pop)

// dosya aktarım yapısı
#pragma pack (push,1)

typedef struct {
   char filename[256];
   uint32_t file_size;
   uint32_t chunk_offset;
   uint32_t chunk_size;
   uint32_t crc32;   
   uint8_t is_last;
   uint8_t data[8192]; 

}rshell_file_chunk_t;

#pragma pack(pop)


/* === Serialize / Deserialize === */

/*
 * rshell_serialize — Header + Payload'ı ağ formatına çevir
 *
 * @param header    Doldurulmuş header struct'ı
 * @param payload   Payload verisi (NULL olabilir, header->length == 0 ise)
 * @param out_buf   Çıktı buffer'ı (en az sizeof(rshell_header_t) + header->length)
 * @param out_len   Yazılan toplam byte sayısı (NULL olabilir)
 * @return          0 = başarılı, < 0 = hata
 */
int rshell_serialize(const rshell_header_t *header, const uint8_t *payload,
                     uint8_t *out_buf, size_t *out_len);

/*
 * rshell_deserialize — Ağ buffer'ından Header + Payload çıkar
 *
 * @param buffer      Gelen ham veri
 * @param buf_len     Buffer boyutu
 * @param out_header  Çıkarılan header (caller tarafından ayrılmış)
 * @param out_payload Çıkarılan payload (fonksiyon malloc yapar, caller free etmeli)
 * @return            0 = başarılı, < 0 = hata kodu
 *                    -2 = geçersiz magic, -3 = geçersiz versiyon
 *                    -4 = buffer küçük, -6 = CRC hatalı
 */
int rshell_deserialize(const uint8_t *buffer, size_t buf_len,
                       rshell_header_t *out_header, uint8_t **out_payload);
                       

#endif /* PROTOCOL_H */
