#include "protocol.h"
#include <string.h>
#include <arpa/inet.h>
#include <zlib.h>
#include <stdlib.h>

// crc32 hesaplama

static uint32_t calculate_crc32(const uint8_t *data, size_t data_len)
{
    return crc32(0L,data,data_len);
}
int rshell_serialize(const rshell_header_t *header,const uint8_t *payload,uint8_t *out_buf,size_t *out_len ){

     if (!header || !out_buf) return -1;

     size_t total_len = sizeof(rshell_header_t) + header->length;
     if (out_len) *out_len = total_len;
     uint8_t *ptr = out_buf;


    uint16_t magic_be = htons(header->magic);
    memcpy(ptr,&magic_be, 2); ptr += 2;

    uint16_t version_be = htons(header->version);
    memcpy(ptr,&version_be, 2); ptr += 2;
    
    uint16_t type_be = htons(header->type);
    memcpy(ptr,&type_be, 2); ptr += 2;
    
    uint32_t len_be = htonl(header->length);
    memcpy(ptr,&len_be, 4); ptr += 4;

    uint32_t seq_be = htonl(header->sequence);
    memcpy(ptr,&seq_be, 4); ptr += 4;

    uint32_t crc_be = 0;
    memcpy(ptr,&crc_be, 4); ptr += 4;
     
// Şimdi CRC hesapla: tüm buffer üzerinde (checksum alanı sıfırlanmış halde)
// checksum alanı offset'i: header'da magic(2)+version(2)+type(2)+length(4)+sequence(4) = 14 bayt
// Yani checksum 14. bayttan itibaren (0-index: 14,15,16,17)

uint32_t crc = calculate_crc32(out_buf, total_len);
uint32_t crc_be_final =htnol(crc);
memcpy(outbuf +14,&crc_be_final,4);

return 0;

}

