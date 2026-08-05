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






crypto_ctx_t *crypto_init();

