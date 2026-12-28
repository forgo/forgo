/*
    legacy.c
    --------
    Reads what was encrypted before libsodium was used, to encrypt it anew.
    Nothing is written this way.

    The encryption was ChaCha20 as in RFC 8439. But the authentication tag was
    not its Poly1305: the last addition leaves out a mask, so the middle limb
    can spill into the lower word. Such a tag still depends on the key and on
    every byte, and is what old records have.
*/

#include "forgo_crypto.h"

#include <sodium.h>
#include <string.h>

static uint32_t load32_le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v);
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

/*
 * Poly1305 using 64-bit limbs for 130-bit arithmetic.
 * Limbs: h0 (44 bits), h1 (44 bits), h2 (42 bits)
 */

static void old_mac(const uint8_t *msg, size_t len, const uint8_t key[32],
                    uint8_t tag[16]) {
  /* Clamp r */
  uint64_t t0 = (uint64_t)load32_le(key) | ((uint64_t)load32_le(key + 4) << 32);
  uint64_t t1 =
      (uint64_t)load32_le(key + 8) | ((uint64_t)load32_le(key + 12) << 32);

  uint64_t r0 = t0 & 0xFFC0FFFFFFF;
  uint64_t r1 = ((t0 >> 44) | (t1 << 20)) & 0xFFFFFC0FFFF;
  uint64_t r2 = (t1 >> 24) & 0x00FFFFFFC0F;

  uint64_t s1 = r1 * 20;
  uint64_t s2 = r2 * 20;

  uint64_t h0 = 0, h1 = 0, h2 = 0;

  size_t off = 0;
  while (off < len) {
    /* Read up to 16 bytes */
    uint8_t block[17];
    memset(block, 0, sizeof(block));
    size_t blen = len - off;
    if (blen > 16)
      blen = 16;
    memcpy(block, msg + off, blen);
    block[blen] = 1; /* pad bit */

    uint64_t b0 =
        (uint64_t)load32_le(block) | ((uint64_t)load32_le(block + 4) << 32);
    uint64_t b1 = (uint64_t)load32_le(block + 8) |
                  ((uint64_t)load32_le(block + 12) << 32);
    uint64_t b2 = (uint64_t)block[16];

    /* h += m */
    h0 += b0 & 0xFFFFFFFFFFF;
    h1 += ((b0 >> 44) | (b1 << 20)) & 0xFFFFFFFFFFF;
    h2 += ((b1 >> 24) | (b2 << 40)) & 0x3FFFFFFFFFF;

    /* h *= r (mod 2^130-5) using 128-bit products */
    __uint128_t d0 =
        (__uint128_t)h0 * r0 + (__uint128_t)h1 * s2 + (__uint128_t)h2 * s1;
    __uint128_t d1 =
        (__uint128_t)h0 * r1 + (__uint128_t)h1 * r0 + (__uint128_t)h2 * s2;
    __uint128_t d2 =
        (__uint128_t)h0 * r2 + (__uint128_t)h1 * r1 + (__uint128_t)h2 * r0;

    /* Partial carry */
    uint64_t c;
    h0 = (uint64_t)d0 & 0xFFFFFFFFFFF;
    c = (uint64_t)(d0 >> 44);
    d1 += c;
    h1 = (uint64_t)d1 & 0xFFFFFFFFFFF;
    c = (uint64_t)(d1 >> 44);
    d2 += c;
    h2 = (uint64_t)d2 & 0x3FFFFFFFFFF;
    c = (uint64_t)(d2 >> 42);
    h0 += c * 5;
    c = h0 >> 44;
    h0 &= 0xFFFFFFFFFFF;
    h1 += c;

    off += blen;
  }

  /* Final carry chain */
  uint64_t c = h1 >> 44;
  h1 &= 0xFFFFFFFFFFF;
  h2 += c;
  c = h2 >> 42;
  h2 &= 0x3FFFFFFFFFF;
  h0 += c * 5;
  c = h0 >> 44;
  h0 &= 0xFFFFFFFFFFF;
  h1 += c;

  /* Compute h + -p = h - (2^130 - 5) */
  uint64_t g0 = h0 + 5;
  c = g0 >> 44;
  g0 &= 0xFFFFFFFFFFF;
  uint64_t g1 = h1 + c;
  c = g1 >> 44;
  g1 &= 0xFFFFFFFFFFF;
  uint64_t g2 = h2 + c - (1ULL << 42);

  /* Select h or h-p based on whether h >= p */
  uint64_t mask = (g2 >> 63) - 1; /* all 1s if g2 >= 0, all 0s if negative */
  h0 = (h0 & ~mask) | (g0 & mask);
  h1 = (h1 & ~mask) | (g1 & mask);
  h2 = (h2 & ~mask) | (g2 & mask);

  /* h = h + s */
  uint64_t s0_val =
      (uint64_t)load32_le(key + 16) | ((uint64_t)load32_le(key + 20) << 32);
  uint64_t s1_val =
      (uint64_t)load32_le(key + 24) | ((uint64_t)load32_le(key + 28) << 32);

  uint64_t f0 = h0 + (s0_val & 0xFFFFFFFFFFF);
  uint64_t f1 = h1 + ((s0_val >> 44) | (s1_val << 20)) + (f0 >> 44);
  f0 &= 0xFFFFFFFFFFF;
  uint64_t f2 = h2 + (s1_val >> 24) + (f1 >> 44);
  f1 &= 0xFFFFFFFFFFF;

  /* Serialize as little-endian 128-bit */
  uint64_t lo = f0 | (f1 << 44);
  uint64_t hi = (f1 >> 20) | (f2 << 24);

  store32_le(tag, (uint32_t)lo);
  store32_le(tag + 4, (uint32_t)(lo >> 32));
  store32_le(tag + 8, (uint32_t)hi);
  store32_le(tag + 12, (uint32_t)(hi >> 32));
}

int forgo_crypto_legacy_open(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *ciphertext, size_t ct_len,
                             const uint8_t tag[16], uint8_t *plaintext) {
  /* The tag is over the ciphertext, zeros up to 16 bytes, and both lengths */
  uint8_t buf[1024 + 32] = {0};
  if (ct_len > 1024)
    return -1;
  memcpy(buf, ciphertext, ct_len);
  size_t pos = (ct_len + 15) / 16 * 16 + 8;
  store32_le(buf + pos, (uint32_t)ct_len);
  pos += 8;

  uint8_t mac_key[32], want[16];
  crypto_stream_chacha20_ietf(mac_key, sizeof(mac_key), nonce, key);
  old_mac(buf, pos, mac_key, want);
  sodium_memzero(mac_key, sizeof(mac_key));
  if (sodium_memcmp(tag, want, 16) != 0)
    return -1;
  return crypto_stream_chacha20_ietf_xor_ic(plaintext, ciphertext, ct_len,
                                            nonce, 1, key);
}
