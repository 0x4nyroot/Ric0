#ifndef CRYPTO_H
#define CRYPTO_H



#include <stdint.h>
#include <stddef.h>


#define RSA_KEY_LEN 2048
#define AES_KEY_LEN 32
#define AES_IV_SIZE 16

typedef struct {

 uint8_t aes_key[32];
 int key_exchanged;
 void *key_pair;

}crypto_ctx_t;

//openssl kütüphanelerini başlatır
int crypto_init(void);
//openssl deki kütüphaneleri temizler
void crypto_cleanup(void);
//crypto context içindeki RSA anahtarlarını serbest bırakır
void crypto_ctx_cleanup(crypto_ctx_t *ctx);
//tekil public/private anahtar nesnesini serbest bırakır
void crypto_free_key(void *key);

//şifreleme
int crypto_aes_encrypt(const uint8_t *key,const uint8_t *plaintext, size_t plain_len,uint8_t *ciphertext,size_t *cipher_len);
//deşifreleme
int crypto_aes_decrypt(const uint8_t *key,const uint8_t *ciphertext, size_t cipher_len,uint8_t *plaintext,size_t *plain_len); 

/* RSA Fonksiyonları */
//rsa key üretir
int crypto_generate_rsa_keypair(crypto_ctx_t *ctx);
//rsa public key üretir
int crypto_generate_rsa_public_key(const crypto_ctx_t *ctx, uint8_t *out_buf, size_t *out_len);
//rsa public key import eder
int crypto_import_public_key(const uint8_t *der_buf, size_t der_len, void **out_key);
//rsa encrypt eder
int crypto_rsa_encrypt(void *pub_key, const uint8_t *data, size_t data_len, uint8_t *encrypted, size_t *enc_len);
//rsa decrypt eder
int crypto_rsa_decrypt(void *priv_key, const uint8_t *encrypted, size_t enc_len, uint8_t *decrypted, size_t *dec_len);

// Dosyanın SHA-256 hash'ini hesaplar (Çıktı 32 byte'lık bir dizi olmalıdır)
int crypto_hash_file(const char *filepath, uint8_t *out_hash);

// stringleri xor ile şifreler.
void crypto_xor_string(char *str, size_t len, uint8_t key);


#endif