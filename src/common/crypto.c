#include "../../include/crypto.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <string.h>


int crypto_init(void){

}


void crypto_cleanup(void){
    
} 

int crypto_aes_encrypt(const uint8_t *key,const uint8_t *plaintext, size_t plain_len,uint8_t *ciphertext,size_t *cipher_len){

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    
    uint8_t iv[AES_IV_SIZE];
    int len;
    int final_len;

   RAND_bytes(iv,16);
   memcpy(ciphertext,iv,16);
   EVP_EncryptInit_ex(ctx,EVP_aes_256_cbc(),NULL,key,iv);
   EVP_EncryptUpdate(ctx,ciphertext +16,&len,plaintext,plain_len);
   EVP_EncryptFinal_ex(ctx,ciphertext +16+len,&final_len);
   *cipher_len = 16 + len + final_len;
   EVP_CIPHER_CTX_free(ctx);
   return 0; 

}