/*
    forgo_base64url.h
    -----------------
    Base64url encoding and decoding (RFC 4648, no padding).
*/

#ifndef FORGO_BASE64URL_H
#define FORGO_BASE64URL_H

#include <stddef.h>
#include <stdint.h>

/*
 * Encode binary data to base64url (no padding).
 * Returns the number of characters written (excluding NUL), or 0 and "" if they
 * don't fit.
 */
size_t forgo_base64url_encode(const uint8_t *in, size_t in_len, char *out,
                              size_t out_cap);

/*
 * Decode base64url string to binary.
 * Returns the number of bytes written.
 */
size_t forgo_base64url_decode(const char *in, uint8_t *out, size_t out_cap);

#endif /* FORGO_BASE64URL_H */
