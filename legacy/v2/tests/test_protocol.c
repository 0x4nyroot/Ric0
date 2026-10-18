/*
 * Aşama 2 Doğrulama Testi
 * Serialize → Deserialize round-trip test
 *
 * V2-1.5 Güncellemesi: Canlı iletişimde kullanılan tüm paket tiplerinin
 * (PKT_HANDSHAKE, PKT_CMD_EXEC, PKT_CMD_RESULT, PKT_HEARTBEAT,
 *  PKT_FILE_UPLOAD, PKT_FILE_DOWNLOAD) round-trip doğrulaması.
 */

#include "../include/protocol.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Renkli çıktı */
#define GREEN "\033[1;32m"
#define RED   "\033[1;31m"
#define CYAN  "\033[1;36m"
#define RESET "\033[0m"

#define TEST_PASS(name) printf(GREEN "  ✓ PASS: " RESET "%s\n", name)
#define TEST_FAIL(name, reason) printf(RED "  ✗ FAIL: " RESET "%s — %s\n", name, reason)

static int passed = 0, failed = 0;

/* Yardımcı: Genel round-trip doğrulama (serialize → deserialize → karşılaştır) */
static void assert_round_trip(const char *test_name, rshell_pkt_t pkt_type,
                              const char *payload_str, uint32_t seq)
{
    uint32_t payload_len = payload_str ? (uint32_t)(strlen(payload_str) + 1) : 0;
    rshell_header_t hdr = {
        .magic    = RSHELL_MAGIC,
        .version  = PROTOCOL_VERSION,
        .type     = (uint16_t)pkt_type,
        .length   = payload_len,
        .sequence = seq,
        .crc32    = 0
    };

    uint8_t wire_buf[4096];
    size_t wire_len = 0;
    int ret = rshell_serialize(&hdr, (const uint8_t *)payload_str, wire_buf, &wire_len);
    if (ret != 0) {
        char err[128];
        snprintf(err, sizeof(err), "serialize başarısız (ret=%d)", ret);
        TEST_FAIL(test_name, err);
        failed++;
        return;
    }

    size_t expected = sizeof(rshell_header_t) + payload_len;
    if (wire_len != expected) {
        char err[128];
        snprintf(err, sizeof(err), "boyut hatalı: beklenen=%zu, dönen=%zu", expected, wire_len);
        TEST_FAIL(test_name, err);
        failed++;
        return;
    }

    rshell_header_t out_hdr;
    uint8_t *out_payload = NULL;
    ret = rshell_deserialize(wire_buf, wire_len, &out_hdr, &out_payload);
    if (ret != 0) {
        char err[128];
        snprintf(err, sizeof(err), "deserialize başarısız (ret=%d)", ret);
        TEST_FAIL(test_name, err);
        failed++;
        return;
    }

    int ok = 1;
    if (out_hdr.magic != RSHELL_MAGIC)      ok = 0;
    if (out_hdr.version != PROTOCOL_VERSION) ok = 0;
    if (out_hdr.type != (uint16_t)pkt_type)  ok = 0;
    if (out_hdr.length != payload_len)       ok = 0;
    if (out_hdr.sequence != seq)             ok = 0;

    if (payload_str && out_payload) {
        if (strcmp((char *)out_payload, payload_str) != 0) ok = 0;
    } else if (payload_str && !out_payload) {
        ok = 0;
    }

    if (ok) {
        TEST_PASS(test_name);
        passed++;
    } else {
        TEST_FAIL(test_name, "header veya payload uyuşmazlığı");
        failed++;
    }

    free(out_payload);
}

int main(void)
{
    printf("\n" CYAN "🧪 Aşama 2 — Protocol Test (Genişletilmiş)" RESET "\n");
    printf("─────────────────────────────────────────────\n");

    /* ═══════════════════════════════════════════════════
     * Bölüm A: Mevcut temel testler
     * ═══════════════════════════════════════════════════ */
    printf("\n  📦 Bölüm A: Temel Round-Trip\n");

    /* === Test 1: Payload'lı paket round-trip (PKT_CMD_EXEC) === */
    {
        const char *test_payload = "whoami";
        rshell_header_t hdr = {
            .magic    = RSHELL_MAGIC,
            .version  = PROTOCOL_VERSION,
            .type     = PKT_CMD_EXEC,
            .length   = strlen(test_payload) + 1,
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
            size_t expected = sizeof(rshell_header_t) + hdr.length;
            if (wire_len != expected) {
                TEST_FAIL("Serialize boyut", "wire_len beklenen boyutla eşleşmedi");
                failed++;
            } else {
                TEST_PASS("Serialize başarılı");
                passed++;
            }

            rshell_header_t out_hdr;
            uint8_t *out_payload = NULL;
            ret = rshell_deserialize(wire_buf, wire_len, &out_hdr, &out_payload);

            if (ret != 0) {
                char err[64];
                snprintf(err, sizeof(err), "rshell_deserialize hata kodu: %d", ret);
                TEST_FAIL("Deserialize", err);
                failed++;
            } else {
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
        memset(bad_buf, 0xFF, sizeof(bad_buf));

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

    /* ═══════════════════════════════════════════════════
     * Bölüm B: Canlı İletişim Senaryoları (V2 Güncellemesi)
     * ═══════════════════════════════════════════════════ */
    printf("\n  🌐 Bölüm B: Canlı İletişim Senaryoları\n");

    /* === Test 5: PKT_HANDSHAKE — Sysinfo round-trip === */
    assert_round_trip(
        "PKT_HANDSHAKE sysinfo round-trip (hostname|os|user)",
        PKT_HANDSHAKE,
        "ghost-pc|Linux|ghost",
        1
    );

    /* === Test 6: PKT_CMD_EXEC — Komut gönderimi round-trip === */
    assert_round_trip(
        "PKT_CMD_EXEC komut gönderimi round-trip",
        PKT_CMD_EXEC,
        "ls -la /tmp",
        2
    );

    /* === Test 7: PKT_CMD_RESULT — Komut sonucu round-trip === */
    assert_round_trip(
        "PKT_CMD_RESULT komut sonucu round-trip",
        PKT_CMD_RESULT,
        "total 128\ndrwxr-xr-x 2 root root 4096 Oct  7 19:00 .\ndrwxr-xr-x 3 root root 4096 Oct  7 18:00 ..",
        3
    );

    /* === Test 8: PKT_HEARTBEAT — Payload'lu heartbeat round-trip === */
    assert_round_trip(
        "PKT_HEARTBEAT payload'lu round-trip (HEARTBEAT mesajı)",
        PKT_HEARTBEAT,
        "HEARTBEAT",
        10
    );

    /* === Test 9: PKT_HEARTBEAT — ACK round-trip === */
    assert_round_trip(
        "PKT_HEARTBEAT ACK round-trip (HEARTBEAT_ACK mesajı)",
        PKT_HEARTBEAT,
        "HEARTBEAT_ACK",
        11
    );

    /* === Test 10: PKT_FILE_UPLOAD — Dosya yükleme round-trip === */
    assert_round_trip(
        "PKT_FILE_UPLOAD dosya yükleme round-trip",
        PKT_FILE_UPLOAD,
        "upload /tmp/test.txt",
        20
    );

    /* === Test 11: PKT_FILE_DOWNLOAD — Dosya indirme round-trip === */
    assert_round_trip(
        "PKT_FILE_DOWNLOAD dosya indirme round-trip",
        PKT_FILE_DOWNLOAD,
        "download /etc/passwd",
        21
    );

    /* === Test 12: PKT_DISCONNECT — Bağlantı kesme round-trip === */
    assert_round_trip(
        "PKT_DISCONNECT bağlantı kesme round-trip",
        PKT_DISCONNECT,
        NULL,
        100
    );

    /* ═══════════════════════════════════════════════════
     * Bölüm C: Sınır Değer Testleri
     * ═══════════════════════════════════════════════════ */
    printf("\n  🔬 Bölüm C: Sınır Değer Testleri\n");

    /* === Test 13: Büyük payload round-trip (2048 byte) === */
    {
        char big_payload[2048];
        memset(big_payload, 'A', sizeof(big_payload) - 1);
        big_payload[sizeof(big_payload) - 1] = '\0';

        rshell_header_t hdr = {
            .magic    = RSHELL_MAGIC,
            .version  = PROTOCOL_VERSION,
            .type     = PKT_CMD_RESULT,
            .length   = (uint32_t)sizeof(big_payload),
            .sequence = 500,
            .crc32    = 0
        };

        uint8_t *wire_buf = malloc(sizeof(rshell_header_t) + sizeof(big_payload));
        if (!wire_buf) {
            TEST_FAIL("Büyük payload", "malloc başarısız");
            failed++;
        } else {
            size_t wire_len = 0;
            rshell_serialize(&hdr, (const uint8_t *)big_payload, wire_buf, &wire_len);

            rshell_header_t out_hdr;
            uint8_t *out_payload = NULL;
            int ret = rshell_deserialize(wire_buf, wire_len, &out_hdr, &out_payload);

            if (ret == 0 && out_payload &&
                out_hdr.length == (uint32_t)sizeof(big_payload) &&
                memcmp(out_payload, big_payload, sizeof(big_payload)) == 0) {
                TEST_PASS("Büyük payload (2048 byte) round-trip");
                passed++;
            } else {
                TEST_FAIL("Büyük payload", "round-trip başarısız");
                failed++;
            }

            free(out_payload);
            free(wire_buf);
        }
    }

    /* === Test 14: Sequence counter artışı doğrulaması === */
    {
        int seq_ok = 1;
        for (uint32_t seq = 0; seq < 5; seq++) {
            rshell_header_t hdr = {
                .magic    = RSHELL_MAGIC,
                .version  = PROTOCOL_VERSION,
                .type     = PKT_CMD_EXEC,
                .length   = 4,
                .sequence = seq + 1000,
                .crc32    = 0
            };

            uint8_t wire_buf[64];
            size_t wire_len = 0;
            rshell_serialize(&hdr, (const uint8_t *)"cmd", wire_buf, &wire_len);

            rshell_header_t out_hdr;
            uint8_t *out_payload = NULL;
            int ret = rshell_deserialize(wire_buf, wire_len, &out_hdr, &out_payload);

            if (ret != 0 || out_hdr.sequence != seq + 1000) {
                seq_ok = 0;
            }
            free(out_payload);
        }

        if (seq_ok) {
            TEST_PASS("Sequence counter ardışık doğrulama (1000-1004)");
            passed++;
        } else {
            TEST_FAIL("Sequence counter", "ardışık sequence uyuşmazlığı");
            failed++;
        }
    }

    /* === Test 15: Yetersiz buffer boyutu reddedilmeli === */
    {
        const char *payload = "data";
        rshell_header_t hdr = {
            .magic    = RSHELL_MAGIC,
            .version  = PROTOCOL_VERSION,
            .type     = PKT_CMD_EXEC,
            .length   = strlen(payload) + 1,
            .sequence = 1,
            .crc32    = 0
        };

        uint8_t wire_buf[256];
        size_t wire_len = 0;
        rshell_serialize(&hdr, (const uint8_t *)payload, wire_buf, &wire_len);

        /* Buffer boyutunu kırp */
        rshell_header_t out_hdr;
        uint8_t *out_payload = NULL;
        int ret = rshell_deserialize(wire_buf, sizeof(rshell_header_t) - 1, &out_hdr, &out_payload);

        if (ret == -1) {
            TEST_PASS("Yetersiz buffer boyutu reddedildi (hata kodu -1)");
            passed++;
        } else {
            char err[64];
            snprintf(err, sizeof(err), "beklenen -1, dönen %d", ret);
            TEST_FAIL("Yetersiz buffer", err);
            failed++;
            free(out_payload);
        }
    }

    /* === Sonuç === */
    printf("─────────────────────────────────────────────\n");
    printf("Sonuç: %d geçti, %d başarısız\n\n", passed, failed);

    return (failed > 0) ? 1 : 0;
}
