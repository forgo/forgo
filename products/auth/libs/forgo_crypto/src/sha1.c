/*
    sha1.c
    ------
    SHA-1 implementation per FIPS 180-4.
    Used only for HMAC-SHA1 (TOTP / RFC 6238). Not for new security uses.
    No external dependencies.
*/

#include "forgo_crypto.h"

#include <stdint.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/*  Helper macros                                                     */
/* ------------------------------------------------------------------ */

#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

/* ------------------------------------------------------------------ */
/*  Internal state                                                    */
/* ------------------------------------------------------------------ */

typedef struct {
  uint32_t state[5];
  uint8_t buf[64];
  uint64_t total;
} SHA1Ctx;

static void sha1_init(SHA1Ctx *ctx) {
  ctx->state[0] = 0x67452301;
  ctx->state[1] = 0xEFCDAB89;
  ctx->state[2] = 0x98BADCFE;
  ctx->state[3] = 0x10325476;
  ctx->state[4] = 0xC3D2E1F0;
  ctx->total = 0;
}

static void sha1_transform(SHA1Ctx *ctx, const uint8_t block[64]) {
  uint32_t w[80];

  for (int i = 0; i < 16; i++) {
    w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
           ((uint32_t)block[i * 4 + 2] << 8) | ((uint32_t)block[i * 4 + 3]);
  }
  for (int i = 16; i < 80; i++) {
    w[i] = ROTL(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
  }

  uint32_t a = ctx->state[0];
  uint32_t b = ctx->state[1];
  uint32_t c = ctx->state[2];
  uint32_t d = ctx->state[3];
  uint32_t e = ctx->state[4];

  for (int i = 0; i < 80; i++) {
    uint32_t f, k;
    if (i < 20) {
      f = (b & c) | (~b & d);
      k = 0x5A827999;
    } else if (i < 40) {
      f = b ^ c ^ d;
      k = 0x6ED9EBA1;
    } else if (i < 60) {
      f = (b & c) | (b & d) | (c & d);
      k = 0x8F1BBCDC;
    } else {
      f = b ^ c ^ d;
      k = 0xCA62C1D6;
    }

    uint32_t temp = ROTL(a, 5) + f + e + k + w[i];
    e = d;
    d = c;
    c = ROTL(b, 30);
    b = a;
    a = temp;
  }

  ctx->state[0] += a;
  ctx->state[1] += b;
  ctx->state[2] += c;
  ctx->state[3] += d;
  ctx->state[4] += e;
}

static void sha1_update(SHA1Ctx *ctx, const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  size_t offset = (size_t)(ctx->total % 64);
  ctx->total += len;

  if (offset + len < 64) {
    memcpy(ctx->buf + offset, p, len);
    return;
  }

  if (offset > 0) {
    size_t fill = 64 - offset;
    memcpy(ctx->buf + offset, p, fill);
    sha1_transform(ctx, ctx->buf);
    p += fill;
    len -= fill;
  }

  while (len >= 64) {
    sha1_transform(ctx, p);
    p += 64;
    len -= 64;
  }

  if (len > 0) {
    memcpy(ctx->buf, p, len);
  }
}

static void sha1_final(SHA1Ctx *ctx, uint8_t out[20]) {
  uint64_t bits = ctx->total * 8;
  size_t offset = (size_t)(ctx->total % 64);

  ctx->buf[offset++] = 0x80;

  if (offset > 56) {
    memset(ctx->buf + offset, 0, 64 - offset);
    sha1_transform(ctx, ctx->buf);
    offset = 0;
  }

  memset(ctx->buf + offset, 0, 56 - offset);

  for (int i = 0; i < 8; i++) {
    ctx->buf[56 + i] = (uint8_t)(bits >> (56 - i * 8));
  }

  sha1_transform(ctx, ctx->buf);

  for (int i = 0; i < 5; i++) {
    out[i * 4] = (uint8_t)(ctx->state[i] >> 24);
    out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
    out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
    out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
  }
}

/* ---- Public API ---- */

void forgo_crypto_sha1(const void *data, size_t len, uint8_t out[20]) {
  SHA1Ctx ctx;
  sha1_init(&ctx);
  sha1_update(&ctx, data, len);
  sha1_final(&ctx, out);
}

void forgo_crypto_hmac_sha1(const uint8_t *key, size_t key_len,
                            const uint8_t *data, size_t data_len,
                            uint8_t out[20]) {
  uint8_t k[64];
  uint8_t ipad[64];
  uint8_t opad[64];

  memset(k, 0, 64);

  if (key_len > 64) {
    forgo_crypto_sha1(key, key_len, k);
  } else {
    memcpy(k, key, key_len);
  }

  for (size_t i = 0; i < 64; i++) {
    ipad[i] = k[i] ^ 0x36;
    opad[i] = k[i] ^ 0x5c;
  }

  /* inner = SHA1(ipad || data) */
  SHA1Ctx ctx;
  sha1_init(&ctx);
  sha1_update(&ctx, ipad, 64);
  sha1_update(&ctx, data, data_len);
  uint8_t inner[20];
  sha1_final(&ctx, inner);

  /* outer = SHA1(opad || inner) */
  sha1_init(&ctx);
  sha1_update(&ctx, opad, 64);
  sha1_update(&ctx, inner, 20);
  sha1_final(&ctx, out);
}
