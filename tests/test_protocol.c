/*
 * Aşama 2 Doğrulama Testi
 * Serialize → Deserialize round-trip test
 */

#include "../src/common/protocol.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Renkli çıktı */
#define GREEN "\033[1;32m"
#define RED   "\033[1;31m"
#define RESET "\033[0m"

#define TEST_PASS(name) printf(GREEN "  ✓ PASS: " RESET "%s\n", name)
#define TEST_FAIL(name, reason) printf(RED "  ✗ FAIL: " RESET "%s — %s\n", name, reason)

int main(void)
{
    int passed = 0, failed = 0;

    printf("\n🧪 Aşama 2 — Protocol Test\n");
    printf("─────────────────────────────\n");

    /* === Test 1: Payload'lı paket round-trip === */
    {
        const char *test_payload = "whoami";
        rshell_header_t hdr = {
            .magic    = RSHELL_MAGIC,
            .version  = PROTOCOL_VERSION,
            .type     = PKT_CMD_EXEC,
            .length   = strlen(test_payload) + 1,  /* null dahil */
            .sequence = 42,
            .crc32    = 0
        };

        uint8_t wire_buf[256];
        size_t wire_len;
        int ret = rshell_serialize(&hdr, (const uint8_t *)test_payload, wire_buf, &wire_len);

        if (ret != 0) {
            TEST_FAIL("Serialize", "rshell_serialize dönüş değeri != 0");
            failed++;
        } else {
            /* Doğru boyut mu? */
            size_t expected = sizeof(rshell_header_t) + hdr.length;
            if (wire_len != expected) {
                TEST_FAIL("Serialize boyut", "wire_len beklenen boyutla eşleşmedi");
                failed++;
            } else {
                TEST_PASS("Serialize başarılı");
                passed++;
            }

            /* Deserialize */
            rshell_header_t out_hdr;
            uint8_t *out_payload = NULL;
            ret = rshell_deserialize(wire_buf, wire_len, &out_hdr, &out_payload);

            if (ret != 0) {
                char err[64];
                snprintf(err, sizeof(err), "rshell_deserialize hata kodu: %d", ret);
                TEST_FAIL("Deserialize", err);
                failed++;
            } else {
                /* Header alanları doğru mu? */
                if (out_hdr.magic != RSHELL_MAGIC) {
                    TEST_FAIL("Magic", "magic bytes uyuşmuyor");
                    failed++;
                } else { TEST_PASS("Magic bytes doğru"); passed++; }

                if (out_hdr.version != PROTOCOL_VERSION) {
                    TEST_FAIL("Version", "versiyon uyuşmuyor");
                    failed++;
                } else { TEST_PASS("Version doğru"); passed++; }

                if (out_hdr.type != PKT_CMD_EXEC) {
                    TEST_FAIL("Type", "paket tipi uyuşmuyor");
                    failed++;
                } else { TEST_PASS("Paket tipi doğru"); passed++; }

                if (out_hdr.sequence != 42) {
                    TEST_FAIL("Sequence", "sequence numarası uyuşmuyor");
                    failed++;
                } else { TEST_PASS("Sequence doğru"); passed++; }

                if (out_hdr.length != hdr.length) {
                    TEST_FAIL("Length", "payload uzunluğu uyuşmuyor");
                    failed++;
                } else { TEST_PASS("Payload uzunluğu doğru"); passed++; }

                /* Payload içeriği doğru mu? */
                if (out_payload && strcmp((char *)out_payload, test_payload) == 0) {
                    TEST_PASS("Payload içeriği doğru");
                    passed++;
                } else {
                    TEST_FAIL("Payload", "payload içeriği uyuşmuyor");
                    failed++;
                }

                free(out_payload);
            }
        }
    }

    /* === Test 2: Payload'sız paket (heartbeat) === */
    {
        rshell_header_t hdr = {
            .magic    = RSHELL_MAGIC,
            .version  = PROTOCOL_VERSION,
            .type     = PKT_HEARTBEAT,
            .length   = 0,
            .sequence = 1,
            .crc32    = 0
        };

        uint8_t wire_buf[64];
        size_t wire_len;
        rshell_serialize(&hdr, NULL, wire_buf, &wire_len);

        rshell_header_t out_hdr;
        uint8_t *out_payload = NULL;
        int ret = rshell_deserialize(wire_buf, wire_len, &out_hdr, &out_payload);

        if (ret == 0 && out_payload == NULL && out_hdr.type == PKT_HEARTBEAT) {
            TEST_PASS("Heartbeat (payload'sız) round-trip");
            passed++;
        } else {
            TEST_FAIL("Heartbeat", "payload'sız paket hatası");
            failed++;
        }
    }

    /* === Test 3: Bozuk magic ile deserialize denemesi === */
    {
        uint8_t bad_buf[32];
        memset(bad_buf, 0xFF, sizeof(bad_buf));  /* Çöp veri */

        rshell_header_t out_hdr;
        uint8_t *out_payload = NULL;
        int ret = rshell_deserialize(bad_buf, sizeof(bad_buf), &out_hdr, &out_payload);

        if (ret == -2) {
            TEST_PASS("Bozuk magic reddedildi (hata kodu -2)");
            passed++;
        } else {
            TEST_FAIL("Bozuk magic", "yanlış hata kodu döndü");
            failed++;
        }
    }

    /* === Test 4: CRC bozulmuş paket === */
    {
        const char *payload = "test";
        rshell_header_t hdr = {
            .magic    = RSHELL_MAGIC,
            .version  = PROTOCOL_VERSION,
            .type     = PKT_CMD_RESULT,
            .length   = strlen(payload) + 1,
            .sequence = 99,
            .crc32    = 0
        };

        uint8_t wire_buf[128];
        size_t wire_len;
        rshell_serialize(&hdr, (const uint8_t *)payload, wire_buf, &wire_len);

        /* Payload'ın bir byte'ını boz */
        wire_buf[wire_len - 1] ^= 0xFF;

        rshell_header_t out_hdr;
        uint8_t *out_payload = NULL;
        int ret = rshell_deserialize(wire_buf, wire_len, &out_hdr, &out_payload);

        if (ret == -6) {
            TEST_PASS("Bozuk CRC reddedildi (hata kodu -6)");
            passed++;
        } else {
            char err[64];
            snprintf(err, sizeof(err), "beklenen -6, dönen %d", ret);
            TEST_FAIL("Bozuk CRC", err);
            failed++;
        }
    }

    /* === Sonuç === */
    printf("─────────────────────────────\n");
    printf("Sonuç: %d geçti, %d başarısız\n\n", passed, failed);

    return (failed > 0) ? 1 : 0;
}
