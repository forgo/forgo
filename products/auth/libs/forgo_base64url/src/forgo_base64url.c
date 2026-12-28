/*
    forgo_base64url.c
    -----------------
    Base64url encoding and decoding (RFC 4648, no padding).
*/

#include "forgo_base64url.h"

#include <string.h>

/* ========================================================================= */
/*  Base64url Encoding / Decoding                                            */
/* ========================================================================= */

static const char b64url_table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

size_t forgo_base64url_encode(const uint8_t *in, size_t in_len, char *out,
                              size_t out_cap) {
  size_t needed = in_len / 3 * 4 + (in_len % 3 ? in_len % 3 + 1 : 0);
  if (needed >= out_cap) {
    if (out_cap > 0)
      out[0] = '\0';
    return 0;
  }

  size_t j = 0;
  for (size_t i = 0; i < in_len; i += 3) {
    uint32_t n = (uint32_t)in[i] << 16;
    if (i + 1 < in_len)
      n |= (uint32_t)in[i + 1] << 8;
    if (i + 2 < in_len)
      n |= (uint32_t)in[i + 2];

    out[j++] = b64url_table[(n >> 18) & 0x3F];
    out[j++] = b64url_table[(n >> 12) & 0x3F];
    if (i + 1 < in_len)
      out[j++] = b64url_table[(n >> 6) & 0x3F];
    if (i + 2 < in_len)
      out[j++] = b64url_table[n & 0x3F];
  }
  out[j] = '\0';
  return j;
}

static const uint8_t b64url_decode_table[256] = {
    ['A'] = 0,  ['B'] = 1,  ['C'] = 2,  ['D'] = 3,  ['E'] = 4,  ['F'] = 5,
    ['G'] = 6,  ['H'] = 7,  ['I'] = 8,  ['J'] = 9,  ['K'] = 10, ['L'] = 11,
    ['M'] = 12, ['N'] = 13, ['O'] = 14, ['P'] = 15, ['Q'] = 16, ['R'] = 17,
    ['S'] = 18, ['T'] = 19, ['U'] = 20, ['V'] = 21, ['W'] = 22, ['X'] = 23,
    ['Y'] = 24, ['Z'] = 25, ['a'] = 26, ['b'] = 27, ['c'] = 28, ['d'] = 29,
    ['e'] = 30, ['f'] = 31, ['g'] = 32, ['h'] = 33, ['i'] = 34, ['j'] = 35,
    ['k'] = 36, ['l'] = 37, ['m'] = 38, ['n'] = 39, ['o'] = 40, ['p'] = 41,
    ['q'] = 42, ['r'] = 43, ['s'] = 44, ['t'] = 45, ['u'] = 46, ['v'] = 47,
    ['w'] = 48, ['x'] = 49, ['y'] = 50, ['z'] = 51, ['0'] = 52, ['1'] = 53,
    ['2'] = 54, ['3'] = 55, ['4'] = 56, ['5'] = 57, ['6'] = 58, ['7'] = 59,
    ['8'] = 60, ['9'] = 61, ['-'] = 62, ['_'] = 63,
};

size_t forgo_base64url_decode(const char *in, uint8_t *out, size_t out_cap) {
  size_t len = strlen(in);
  size_t o = 0;
  uint32_t acc = 0;
  int bits = 0;
  for (size_t i = 0; i < len; i++) {
    char c = in[i];
    if (c == '=' || c == '\0')
      break;
    acc = (acc << 6) | b64url_decode_table[(unsigned char)c];
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (o < out_cap)
        out[o++] = (uint8_t)(acc >> bits);
    }
  }
  return o;
}
