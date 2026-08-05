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


int crypto_init(void);
  

void crypto_cleanup(void);

int crypto_aes_encrypt(const uint8_t *key,const uint8_t *plaintext, size_t plain_len,uint8_t *ciphertext,size_t *cipher_len);


int crypto_aes_decrypt(const uint8_t *key,const uint8_t *ciphertext, size_t cipher_len,uint8_t *plaintext,size_t *plain_len); 


#endif