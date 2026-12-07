#ifndef CRYPTO_H
#define CRYPTO_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

#define KEY_LEN   32
#define NONCE_LEN 12
#define TAG_LEN   16

void sha256(const uint8_t *m, size_t n, uint8_t out[32]);
void hmac_sha256(const uint8_t key[32], const uint8_t *m, size_t n, uint8_t out[32]);
void hkdf_sha256(const uint8_t ikm[32], const uint8_t *salt, size_t sl,
                 const uint8_t *info, size_t il, uint8_t out[KEY_LEN]);

/* AEAD مطابق RFC 8439 (ChaCha20-Poly1305) — aad قد يكون NULL/0.
   out يتسع لـ n+TAG_LEN. المُخرَج: نص مشفّر ثم tag بترتيب MAC القياسي. */
int  aead_seal(const uint8_t key[KEY_LEN], const uint8_t nonce[NONCE_LEN],
               const uint8_t *aad, size_t al,
               const uint8_t *pt, size_t n, uint8_t *out);
int  aead_open(const uint8_t key[KEY_LEN], const uint8_t nonce[NONCE_LEN],
               const uint8_t *aad, size_t al,
               const uint8_t *ct, size_t n, uint8_t *out);
void rand_bytes(uint8_t *buf, size_t n);
#endif
