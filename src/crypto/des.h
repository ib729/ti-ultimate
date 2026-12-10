#ifndef TIU_CRYPTO_DES_H
#define TIU_CRYPTO_DES_H
#include <stdint.h>
void tiu_des_encrypt_block(const uint8_t key[8], const uint8_t in[8], uint8_t out[8]);
void tiu_des3_ecb_encrypt(const uint8_t key24[24], const uint8_t in[8], uint8_t out[8]);
void tiu_des3_ecb_decrypt(const uint8_t key24[24], const uint8_t in[8], uint8_t out[8]);
/* Expand three 7-byte packed keys into three 8-byte DES keys with odd parity. */
void tiu_des_expand_keymat(const uint8_t keymat[21], uint8_t key24[24]);
#endif
