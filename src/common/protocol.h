#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>

/* Büyülü mühür (Magic Bytes) - Bizim paketimiz olduğunu anlamak için */
#define RSHELL_MAGIC 0x4748  /* 'G' ve 'H' harflerinin hex karşılığı */
#define PROTOCOL_VERSION 1


typedef enum {
    PKT_HANDSHAKE,
    PKT_CMD_EXEC,
    PKT_CMD_RESULT,
    PKT_FILE_UPLOAD,
    PKT_FILE_DOWNLOAD,
    PKT_HEARTBEAT,
    PKT_DISCONNECT     /* Typo düzeltildi: DISCONNET -> DISCONNECT */
} rshell_pkt_t;

// #pragma pack(push, 1) C compiler'a "bu değişkenlerin arasına boşluk koyma, sıkıştır" der.
// Ağ üzerinden veri yollarken bu çok önemlidir.
#pragma pack(push, 1)
typedef struct { 
    uint16_t magic;
    uint16_t version;
    uint16_t type;
    uint32_t length;
    uint32_t sequence;
    uint32_t crc32;
} rshell_header_t;
#pragma pack(pop)

#endif /* PROTOCOL_H */
