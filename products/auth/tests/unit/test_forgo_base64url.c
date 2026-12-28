/*
    test_forgo_base64url.c
    ----------------------
    Unit tests for forgo_base64url: base64url encoding and decoding.
    Test vectors from RFC 4648 Section 10.
*/

#include "test_framework.h"
#include "forgo_base64url.h"

#include <string.h>
#include <stdint.h>

/* ========================================================================= */
/*  Base64url Encoding                                                       */
/* ========================================================================= */

TEST(b64url_encode_empty) {
    char out[16];
    size_t n = forgo_base64url_encode((const uint8_t *)"", 0, out, sizeof(out));
    ASSERT_EQ(n, 0);
    ASSERT_STR_EQ(out, "");
}

TEST(b64url_encode_f) {
    char out[16];
    forgo_base64url_encode((const uint8_t *)"f", 1, out, sizeof(out));
    ASSERT_STR_EQ(out, "Zg");
}

TEST(b64url_encode_fo) {
    char out[16];
    forgo_base64url_encode((const uint8_t *)"fo", 2, out, sizeof(out));
    ASSERT_STR_EQ(out, "Zm8");
}

TEST(b64url_encode_foo) {
    char out[16];
    forgo_base64url_encode((const uint8_t *)"foo", 3, out, sizeof(out));
    ASSERT_STR_EQ(out, "Zm9v");
}

TEST(b64url_encode_foob) {
    char out[16];
    forgo_base64url_encode((const uint8_t *)"foob", 4, out, sizeof(out));
    ASSERT_STR_EQ(out, "Zm9vYg");
}

TEST(b64url_encode_fooba) {
    char out[16];
    forgo_base64url_encode((const uint8_t *)"fooba", 5, out, sizeof(out));
    ASSERT_STR_EQ(out, "Zm9vYmE");
}

TEST(b64url_encode_foobar) {
    char out[16];
    forgo_base64url_encode((const uint8_t *)"foobar", 6, out, sizeof(out));
    ASSERT_STR_EQ(out, "Zm9vYmFy");
}

TEST(b64url_encode_urlsafe) {
    uint8_t data[3] = {0xfb, 0xef, 0xbe};
    char out[16];
    forgo_base64url_encode(data, 3, out, sizeof(out));
    ASSERT(!strchr(out, '+'));
    ASSERT(!strchr(out, '/'));
}

TEST(b64url_encode_small_buf) {
    char out[2];
    size_t n = forgo_base64url_encode((const uint8_t *)"foobar", 6, out, sizeof(out));
    ASSERT_EQ(n, 0);
}

/* ========================================================================= */
/*  Base64url Decoding                                                       */
/* ========================================================================= */

TEST(b64url_decode_empty) {
    uint8_t out[16];
    size_t n = forgo_base64url_decode("", out, sizeof(out));
    ASSERT_EQ(n, 0);
}

TEST(b64url_decode_Zg) {
    uint8_t out[16];
    size_t n = forgo_base64url_decode("Zg", out, sizeof(out));
    ASSERT_EQ(n, 1);
    ASSERT_EQ(out[0], 'f');
}

TEST(b64url_decode_Zm9v) {
    uint8_t out[16];
    size_t n = forgo_base64url_decode("Zm9v", out, sizeof(out));
    ASSERT_EQ(n, 3);
    ASSERT_MEM_EQ(out, "foo", 3);
}

TEST(b64url_decode_foobar) {
    uint8_t out[16];
    size_t n = forgo_base64url_decode("Zm9vYmFy", out, sizeof(out));
    ASSERT_EQ(n, 6);
    ASSERT_MEM_EQ(out, "foobar", 6);
}

TEST(b64url_roundtrip) {
    const uint8_t data[] = {0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD,
                             0x80, 0x7F, 0x40, 0x3F, 0x20, 0x10};
    char encoded[64];
    forgo_base64url_encode(data, sizeof(data), encoded, sizeof(encoded));

    uint8_t decoded[64];
    size_t n = forgo_base64url_decode(encoded, decoded, sizeof(decoded));
    ASSERT_EQ(n, sizeof(data));
    ASSERT_MEM_EQ(data, decoded, sizeof(data));
}

TEST(b64url_decode_with_padding) {
    uint8_t out[16];
    size_t n = forgo_base64url_decode("Zg==", out, sizeof(out));
    ASSERT_EQ(n, 1);
    ASSERT_EQ(out[0], 'f');
}

/* ========================================================================= */
/*  Main                                                                     */
/* ========================================================================= */

TEST(encode_needs_just_enough_room) {
    const uint8_t in[17] = {1, 2, 3};
    char out[32];
    for (size_t len = 1; len <= sizeof(in); len++) {
        size_t n = forgo_base64url_encode(in, len, out, sizeof(out));
        ASSERT_EQ(n, (len * 4 + 2) / 3);
        ASSERT_EQ(forgo_base64url_encode(in, len, out, n + 1), n);
        strcpy(out, "before");
        ASSERT_EQ(forgo_base64url_encode(in, len, out, n), 0);
        ASSERT_STR_EQ(out, ""); /* not what was there */
    }
}

int main(void) {
    fprintf(stderr, "\n=== forgo_base64url tests ===\n\n");

    /* Encode */
    RUN(encode_needs_just_enough_room);
    RUN(b64url_encode_empty);
    RUN(b64url_encode_f);
    RUN(b64url_encode_fo);
    RUN(b64url_encode_foo);
    RUN(b64url_encode_foob);
    RUN(b64url_encode_fooba);
    RUN(b64url_encode_foobar);
    RUN(b64url_encode_urlsafe);
    RUN(b64url_encode_small_buf);

    /* Decode */
    RUN(b64url_decode_empty);
    RUN(b64url_decode_Zg);
    RUN(b64url_decode_Zm9v);
    RUN(b64url_decode_foobar);
    RUN(b64url_roundtrip);
    RUN(b64url_decode_with_padding);

    return test_summary();
}
