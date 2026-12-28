/*
    totp.c
    ------
    TOTP verification per RFC 6238.
    Uses HMAC-SHA1 as the hash function (RFC 4226 HOTP base).
    Supports 6-digit codes with 30-second time steps.
*/

#include "forgo_crypto.h"

#include <stdint.h>
#include <string.h>

/* ---- HOTP (RFC 4226) ---- */

static uint32_t hotp(const uint8_t *key, size_t key_len, uint64_t counter) {
  /* Encode counter as big-endian 8 bytes */
  uint8_t msg[8];
  for (int i = 7; i >= 0; i--) {
    msg[i] = (uint8_t)(counter & 0xFF);
    counter >>= 8;
  }

  /* HMAC-SHA1(key, counter) */
  uint8_t hash[20];
  forgo_crypto_hmac_sha1(key, key_len, msg, 8, hash);

  /* Dynamic truncation */
  int offset = hash[19] & 0x0F;
  uint32_t code = ((uint32_t)(hash[offset] & 0x7F) << 24) |
                  ((uint32_t)hash[offset + 1] << 16) |
                  ((uint32_t)hash[offset + 2] << 8) |
                  ((uint32_t)hash[offset + 3]);

  return code % 1000000; /* 6-digit code */
}

/* ---- TOTP (RFC 6238) ---- */

int forgo_crypto_totp_verify(const uint8_t *key, size_t key_len,
                             uint64_t time_now, int window,
                             const char *code_str, uint64_t last_step,
                             uint64_t *matched_step) {
  if (!key || !code_str || key_len == 0)
    return -1;

  /* Parse the 6-digit code string */
  if (strlen(code_str) != 6)
    return -1;

  uint32_t user_code = 0;
  for (int i = 0; i < 6; i++) {
    char c = code_str[i];
    if (c < '0' || c > '9')
      return -1;
    user_code = user_code * 10 + (uint32_t)(c - '0');
  }

  /* Check current time step and +-window steps */
  uint64_t time_step = time_now / 30;

  for (int i = -window; i <= window; i++) {
    uint64_t step = time_step + (uint64_t)(int64_t)i;
    /* Replay guard: skip steps already used */
    if (last_step > 0 && step <= last_step)
      continue;
    uint32_t expected = hotp(key, key_len, step);
    if (expected == user_code) {
      if (matched_step)
        *matched_step = step;
      return 0; /* Match */
    }
  }

  return -1; /* No match in window */
}

int forgo_crypto_totp_generate(const uint8_t *key, size_t key_len,
                               uint64_t time_now, char out[7]) {
  if (!key || key_len == 0)
    return -1;

  uint64_t time_step = time_now / 30;
  uint32_t code = hotp(key, key_len, time_step);

  /* Format as zero-padded 6-digit string */
  for (int i = 5; i >= 0; i--) {
    out[i] = '0' + (char)(code % 10);
    code /= 10;
  }
  out[6] = '\0';

  return 0;
}
