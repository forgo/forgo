/*
    sodium.c
    --------
    Everything of forgo_crypto that libsodium has. SHA-1, for TOTP, is in
    sha1.c.
*/

#include "forgo_crypto.h"

#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Before main, so before any use. It fails only without a source of random
   bytes: then nothing here can be trusted. */
__attribute__((constructor)) static void start(void) {
  if (sodium_init() < 0) {
    fputs("forgo_crypto: libsodium can't start\n", stderr);
    abort();
  }
}

void forgo_crypto_sha256(const void *data, size_t len, uint8_t out[32]) {
  crypto_hash_sha256(out, data, len);
}

void forgo_crypto_sha512(const void *data, size_t len, uint8_t out[64]) {
  crypto_hash_sha512(out, data, len);
}

void forgo_crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                              const uint8_t *data, size_t data_len,
                              uint8_t out[32]) {
  crypto_auth_hmacsha256_state st;
  crypto_auth_hmacsha256_init(&st, key, key_len);
  crypto_auth_hmacsha256_update(&st, data, data_len);
  crypto_auth_hmacsha256_final(&st, out);
  sodium_memzero(&st, sizeof(st));
}

int forgo_crypto_chacha20poly1305_seal(const uint8_t key[32],
                                       const uint8_t nonce[12],
                                       const uint8_t *plaintext, size_t pt_len,
                                       const uint8_t *aad, size_t aad_len,
                                       uint8_t *ciphertext, uint8_t tag[16]) {
  return crypto_aead_chacha20poly1305_ietf_encrypt_detached(
      ciphertext, tag, NULL, plaintext, pt_len, aad, aad_len, NULL, nonce, key);
}

int forgo_crypto_chacha20poly1305_open(const uint8_t key[32],
                                       const uint8_t nonce[12],
                                       const uint8_t *ciphertext, size_t ct_len,
                                       const uint8_t *aad, size_t aad_len,
                                       const uint8_t tag[16],
                                       uint8_t *plaintext) {
  return crypto_aead_chacha20poly1305_ietf_decrypt_detached(
      plaintext, NULL, ciphertext, ct_len, tag, aad, aad_len, nonce, key);
}

int forgo_crypto_random_bytes(void *buf, size_t len) {
  randombytes_buf(buf, len); /* aborts if there are none */
  return 0;
}

void forgo_crypto_random_close(void) {
  randombytes_close();
}

int forgo_crypto_constant_time_cmp(const void *a, const void *b, size_t len) {
  return sodium_memcmp(a, b, len);
}

void forgo_crypto_wipe(void *buf, size_t len) {
  sodium_memzero(buf, len);
}

int forgo_crypto_key_from_base64(const char *text, uint8_t key[32]) {
  static const int variants[] = {
      sodium_base64_VARIANT_ORIGINAL, sodium_base64_VARIANT_ORIGINAL_NO_PADDING,
      sodium_base64_VARIANT_URLSAFE, sodium_base64_VARIANT_URLSAFE_NO_PADDING};
  size_t len = strlen(text);
  for (size_t i = 0; i < sizeof(variants) / sizeof(variants[0]); i++) {
    size_t n;
    /* It is an error if there is more than fits */
    if (sodium_base642bin(key, 32, text, len, " \r\n", &n, NULL, variants[i]) ==
            0 &&
        n == 32)
      return 0;
  }
  sodium_memzero(key, 32);
  return -1;
}

int forgo_crypto_ed25519_from_seed(ForgoEd25519Key *key,
                                   const uint8_t seed[32]) {
  memcpy(key->seed, seed, 32);
  return crypto_sign_seed_keypair(key->pubkey, key->expanded, seed);
}

int forgo_crypto_ed25519_keygen(ForgoEd25519Key *key) {
  uint8_t seed[32];
  randombytes_buf(seed, sizeof(seed));
  int rc = forgo_crypto_ed25519_from_seed(key, seed);
  sodium_memzero(seed, sizeof(seed));
  return rc;
}

int forgo_crypto_ed25519_sign(const ForgoEd25519Key *key, const void *msg,
                              size_t len, uint8_t sig[64]) {
  return crypto_sign_detached(sig, NULL, msg, len, key->expanded);
}

int forgo_crypto_ed25519_verify(const uint8_t pubkey[32], const void *msg,
                                size_t len, const uint8_t sig[64]) {
  return crypto_sign_verify_detached(sig, msg, len, pubkey);
}
