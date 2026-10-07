#include "../../include/crypto.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <string.h>


int crypto_init(void){
    OpenSSL_add_all_algorithms();
return 0;
}

void crypto_cleanup(void){
        EVP_cleanup();
} 

/* crypto_ctx_t içerisindeki EVP_PKEY anahtar çiftini serbest bırakır */
void crypto_ctx_cleanup(crypto_ctx_t *ctx){
    if (ctx && ctx->key_pair) {
        EVP_PKEY_free((EVP_PKEY *)ctx->key_pair);
        ctx->key_pair = NULL;
    }
}

/* Tekil EVP_PKEY nesnesini bellek sızıntısını önlemek için serbest bırakır */
void crypto_free_key(void *key){
    if (key) {
        EVP_PKEY_free((EVP_PKEY *)key);
    }
}

// AES encryption
int crypto_aes_encrypt(const uint8_t *key,const uint8_t *plaintext, size_t plain_len,uint8_t *ciphertext,size_t *cipher_len){

    /* Parametre ve işaretçi denetimi */
    if (!key || !plaintext || !ciphertext || !cipher_len) {
        return -1;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    
    uint8_t iv[AES_IV_SIZE];
    int len = 0;
    int final_len = 0;

    if (RAND_bytes(iv, AES_IV_SIZE) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    memcpy(ciphertext, iv, AES_IV_SIZE);

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1 ||
        EVP_EncryptUpdate(ctx, ciphertext + AES_IV_SIZE, &len, plaintext, (int)plain_len) != 1 ||
        EVP_EncryptFinal_ex(ctx, ciphertext + AES_IV_SIZE + len, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    *cipher_len = AES_IV_SIZE + len + final_len;
    EVP_CIPHER_CTX_free(ctx);
    return 0; 
}

// AES decryption
int crypto_aes_decrypt(const uint8_t *key,const uint8_t *ciphertext,size_t cipher_len,uint8_t *plaintext,size_t *plain_len){

    /*
     * Güvenlik Kontrolü: cipher_len < AES_IV_SIZE (16 bayt) ise,
     * cipher_len - 16 işlemi size_t alt taşmasına (underflow) yol açar.
     * Bu durum devasa bir tampon taşmasına ve SIGSEGV'e neden olur.
     */
    if (!key || !ciphertext || !plaintext || !plain_len || cipher_len < AES_IV_SIZE) {
        return -1;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    uint8_t iv[AES_IV_SIZE];  
    int len = 0;
    int final_len = 0;       

    memcpy(iv, ciphertext, AES_IV_SIZE);

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1 ||
        EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext + AES_IV_SIZE, (int)(cipher_len - AES_IV_SIZE)) != 1 ||
        EVP_DecryptFinal_ex(ctx, plaintext + len, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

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
 //rsa encrypt
int crypto_rsa_encrypt(void *pub_key, const uint8_t *data, size_t data_len, uint8_t *encrypted, size_t *enc_len) {
    if(pub_key == NULL || data == NULL || enc_len == NULL || encrypted == NULL){
        return -1;
    } 
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new((EVP_PKEY *)pub_key, NULL);
    if(ctx == NULL){
       return -1; 
    }
    if (EVP_PKEY_encrypt_init(ctx) <= 0) {
    EVP_PKEY_CTX_free(ctx);
    return -1;
    }
    if(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0){
     EVP_PKEY_CTX_free(ctx);
     return -1;  
    }
    if(EVP_PKEY_encrypt(ctx, encrypted, enc_len, data, data_len) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    
    EVP_PKEY_CTX_free(ctx);
    return 0;
}

//rsa decrypt public key ile şifrelenmiş mesajı private key ile deşifre eder
int crypto_rsa_decrypt(void *priv_key, const uint8_t *encrypted, size_t enc_len, uint8_t *decrypted, size_t *dec_len) {
    
       if(priv_key == NULL || encrypted == NULL || dec_len == NULL || decrypted == NULL) {
        return -1;
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new((EVP_PKEY *)priv_key, NULL);
    if(ctx ==NULL){
        return -1;
    }
    if(EVP_PKEY_decrypt_init(ctx)<= 0){
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }
    if(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0){
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    /* 1. Adım: Gerekli çıktı buffer boyutunu öğren (NULL ile çağır) */
    size_t needed_len = 0;
    if(EVP_PKEY_decrypt(ctx, NULL, &needed_len, encrypted, enc_len) <= 0){
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    /* 2. Adım: Geçici buffer ayır ve asıl decrypt'i yap */
    uint8_t *temp_buf = malloc(needed_len);
    if(!temp_buf){
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    size_t actual_len = needed_len;
    if(EVP_PKEY_decrypt(ctx, temp_buf, &actual_len, encrypted, enc_len) <= 0){
        free(temp_buf);
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    /* 3. Adım: Sonucu caller'ın buffer'ına kopyala */
    if(actual_len > *dec_len){
        free(temp_buf);
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    memcpy(decrypted, temp_buf, actual_len);
    *dec_len = actual_len;
    free(temp_buf);
    EVP_PKEY_CTX_free(ctx);
    return 0;

}
// dosya hash üretme sha256 ile dosyayı okuyup hashini hesaplar...
int crypto_hash_file(const char *filepath, uint8_t *out_hash) {
   FILE *fp = fopen(filepath,"rb");
   if(fp == NULL){
    return -1;
   }

   EVP_MD_CTX *mdctx = EVP_MD_CTX_new();

   if(mdctx == NULL){
    fclose(fp);
    return -1;  
   }

   EVP_DigestInit_ex(mdctx,EVP_sha256(),NULL);
   uint8_t buffer[4096];
   size_t bytes_read;
   
   while((bytes_read = fread(buffer,1,sizeof(buffer),fp)) > 0){

     EVP_DigestUpdate(mdctx, buffer, bytes_read);
   }

   unsigned int md_len;
   EVP_DigestFinal_ex(mdctx, out_hash, &md_len);

   EVP_MD_CTX_free(mdctx);
   fclose(fp);

   return 0;
   

}

void crypto_xor_string(char *str, size_t len, uint8_t key){
   for(size_t i = 0; i < len; i++){
    str[i] ^= key;
   }
}
