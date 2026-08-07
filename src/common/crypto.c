#include "../../include/crypto.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <string.h>


int crypto_init(void){
    OpenSSL_add_all_algorithms();
return 0;
}


void crypto_cleanup(void){
        EVP_cleanup();

} 

// AES encryption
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

// AES decryption
int crypto_aes_decrypt(const uint8_t *key,const uint8_t *ciphertext,size_t cipher_len,uint8_t *plaintext,size_t *plain_len){

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    uint8_t iv[AES_IV_SIZE];  
    int len;
    int final_len;       

    
    memcpy(iv,ciphertext,16);
    EVP_DecryptInit_ex(ctx,EVP_aes_256_cbc(),NULL,key,iv);
    EVP_DecryptUpdate(ctx,plaintext,&len,ciphertext+16,cipher_len-16);
    EVP_DecryptFinal_ex(ctx,plaintext + len,&final_len);
    *plain_len = len + final_len;
    EVP_CIPHER_CTX_free(ctx);
    return 0;

}

// RSA key produce and save to ctx
int crypto_generate_rsa_keypair(crypto_ctx_t *ctx){

 EVP_PKEY *pkey = NULL;
 EVP_PKEY_CTX *kctx =EVP_PKEY_CTX_new_id(EVP_PKEY_RSA,NULL);   
 EVP_PKEY_keygen_init(kctx);
 EVP_PKEY_CTX_set_rsa_keygen_bits(kctx,RSA_KEY_LEN);
 EVP_PKEY_keygen(kctx,&pkey);
 EVP_PKEY_CTX_free(kctx);
 ctx->key_pair = pkey;
 return 0;
}
//rsa private key to DER format
int crypto_generate_rsa_public_key(const crypto_ctx_t *ctx, uint8_t *out_buf, size_t *out_len) {
  if(ctx == NULL || ctx->key_pair ==NULL){
    return -1;
  }
  uint8_t *temp_ptr = out_buf;

  int len = i2d_PUBKEY(ctx->key_pair, &temp_ptr);
  if(len < 0){
    return -1;
  }

  *out_len =len;
  return 0;
}
 // rsa public key convert to evp_pkey struct
int crypto_import_public_key(const uint8_t *der_buf, size_t der_len, void **out_key) {
  
  if(der_buf == NULL || out_key == NULL || der_len == 0){
   
    return -1;
  } 
  const uint8_t *temp_ptr = der_buf;
  EVP_PKEY *pkey = d2i_PUBKEY(NULL,&temp_ptr,der_len);
  
  if(pkey == NULL){   
    return -1;
  }
  else{
    *out_key = pkey;
  }
  return 0;

}
