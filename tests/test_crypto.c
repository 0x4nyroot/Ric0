/*
 * Aşama 3 Doğrulama Testi
 * AES-256-CBC Encrypt -> Decrypt round-trip test
 */

#include "../include/crypto.h"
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

    printf("\n🧪 Aşama 3 — Crypto Test (AES)\n");
    printf("─────────────────────────────\n");

    crypto_init();

    /* === Test 1: AES Round-trip (Encrypt -> Decrypt) === */
    {
        uint8_t key[AES_KEY_LEN];
        memset(key, 0x42, AES_KEY_LEN); // Sabit bir test anahtarı

        const char *plaintext = "Bu cok gizli bir mesajdir! Ters kabuk trafikleri sifreleniyor.";
        size_t plain_len = strlen(plaintext) + 1; // null terminator dahil

        uint8_t ciphertext[512];
        size_t cipher_len = 0;

        // 1. Şifreleme
        int ret = crypto_aes_encrypt(key, (const uint8_t *)plaintext, plain_len, ciphertext, &cipher_len);

        if (ret != 0) {
            TEST_FAIL("AES Encrypt", "crypto_aes_encrypt hata döndürdü");
            failed++;
        } else if (cipher_len <= 16) {
             TEST_FAIL("AES Encrypt Boyut", "ciphertext boyutu çok küçük (IV eklenmemiş olabilir)");
             failed++;
        } else {
            TEST_PASS("AES Encrypt başarılı");
            passed++;

            // 2. Çözme (Farklı bir buffer'a)
            uint8_t decrypted[512];
            size_t decrypted_len = 0;

            ret = crypto_aes_decrypt(key, ciphertext, cipher_len, decrypted, &decrypted_len);

            if (ret != 0) {
                 TEST_FAIL("AES Decrypt", "crypto_aes_decrypt hata döndürdü");
                 failed++;
            } else {
                 // 3. İçerik Doğrulama
                 if (decrypted_len != plain_len) {
                      char err[128];
                      snprintf(err, sizeof(err), "Çözülen boyut uyuşmuyor. Beklenen: %zu, Gelen: %zu", plain_len, decrypted_len);
                      TEST_FAIL("AES Decrypt Boyut", err);
                      failed++;
                 } else if (memcmp(plaintext, decrypted, plain_len) != 0) {
                      TEST_FAIL("AES Decrypt İçerik", "Çözülen metin orijinaliyle aynı değil!");
                      failed++;
                 } else {
                      TEST_PASS("AES Decrypt başarılı (İçerik orijinal metinle birebir eşleşti)");
                      passed++;
                 }
            }
        }
    }

    /* === Test 2: RSA Anahtar Üretimi ve İhracı === */
    crypto_ctx_t server_ctx = {0};
    uint8_t der_buf[2048];
    size_t der_len = 0;

    int ret = crypto_generate_rsa_keypair(&server_ctx);
    if (ret != 0) {
        TEST_FAIL("RSA Keypair", "crypto_generate_rsa_keypair hata döndürdü");
        failed++;
    } else {
        TEST_PASS("RSA Keypair üretimi başarılı");
        passed++;

        ret = crypto_generate_rsa_public_key(&server_ctx, der_buf, &der_len);
        if (ret != 0 || der_len == 0) {
            TEST_FAIL("RSA Export", "crypto_generate_rsa_public_key hata döndürdü");
            failed++;
        } else {
            TEST_PASS("RSA Public Key DER export başarılı");
            passed++;

            /* === Test 3: RSA İthalat ve Şifreleme/Çözme === */
            void *client_pub_key = NULL;
            ret = crypto_import_public_key(der_buf, der_len, &client_pub_key);
            if (ret != 0 || client_pub_key == NULL) {
                TEST_FAIL("RSA Import", "crypto_import_public_key hata döndürdü");
                failed++;
            } else {
                TEST_PASS("RSA Public Key import başarılı");
                passed++;

                const uint8_t secret_aes_key[32] = {
                    '0','1','2','3','4','5','6','7','8','9','0','1','2','3','4','5',
                    '6','7','8','9','0','1','2','3','4','5','6','7','8','9','0','1'
                };
                uint8_t encrypted_key[512];
                size_t enc_len = sizeof(encrypted_key);
                
                ret = crypto_rsa_encrypt(client_pub_key, secret_aes_key, sizeof(secret_aes_key), encrypted_key, &enc_len);
                if (ret != 0) {
                    TEST_FAIL("RSA Encrypt", "crypto_rsa_encrypt hata döndürdü");
                    failed++;
                } else {
                    TEST_PASS("RSA Encrypt (AES anahtarını şifreleme) başarılı");
                    passed++;

                    uint8_t decrypted_key[32];
                    size_t dec_len = sizeof(decrypted_key);
                    
                    ret = crypto_rsa_decrypt(server_ctx.key_pair, encrypted_key, enc_len, decrypted_key, &dec_len);
                    if (ret != 0) {
                        TEST_FAIL("RSA Decrypt", "crypto_rsa_decrypt hata döndürdü");
                        failed++;
                    } else if (dec_len != sizeof(secret_aes_key) || memcmp(secret_aes_key, decrypted_key, dec_len) != 0) {
                        TEST_FAIL("RSA Decrypt İçerik", "Çözülen AES anahtarı orijinaliyle aynı değil!");
                        failed++;
                    } else {
                        TEST_PASS("RSA Decrypt (AES anahtarını çözme) başarılı");
                        passed++;
                    }
                }
                
                // Client tarafındaki public key'i temizle
                // EVP_PKEY_free(client_pub_key); // test için şimdilik atlıyoruz
            }
        }
    }

    crypto_cleanup();

    /* === Sonuç === */
    printf("─────────────────────────────\n");
    printf("Sonuç: %d geçti, %d başarısız\n\n", passed, failed);

    return (failed > 0) ? 1 : 0;
}
