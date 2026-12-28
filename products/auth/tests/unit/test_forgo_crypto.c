/*
    test_forgo_crypto.c
    -------------
    Unit tests for forgo_crypto: SHA-256, SHA-512, HMAC-SHA256, Ed25519,
    CSPRNG, constant-time compare, and secure wipe.

    Test vectors sourced from:
    - SHA-256/SHA-512: NIST FIPS 180-4 / NIST CSRC examples
    - HMAC-SHA256: RFC 4231
    - Ed25519: RFC 8032 Section 7.1
*/

#include "test_framework.h"
#include "forgo_crypto.h"

#include <string.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>

/* ========================================================================= */
/*  SHA-256 (FIPS 180-4)                                                     */
/* ========================================================================= */

/* NIST Example: empty string */
TEST(sha256_empty) {
    uint8_t out[32];
    forgo_crypto_sha256("", 0, out);
    uint8_t expected[32];
    hex_to_bytes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                 expected, 32);
    ASSERT_MEM_EQ(out, expected, 32);
}

/* NIST Example: "abc" */
TEST(sha256_abc) {
    uint8_t out[32];
    forgo_crypto_sha256("abc", 3, out);
    uint8_t expected[32];
    hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                 expected, 32);
    ASSERT_MEM_EQ(out, expected, 32);
}

/* NIST Example: 448-bit message (56 bytes) - two-block boundary */
TEST(sha256_448bit) {
    const char *msg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    uint8_t out[32];
    forgo_crypto_sha256(msg, strlen(msg), out);
    uint8_t expected[32];
    hex_to_bytes("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
                 expected, 32);
    ASSERT_MEM_EQ(out, expected, 32);
}

/* NIST Example: 896-bit message (112 bytes) - tests multi-block */
TEST(sha256_896bit) {
    const char *msg = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
                      "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    uint8_t out[32];
    forgo_crypto_sha256(msg, strlen(msg), out);
    uint8_t expected[32];
    hex_to_bytes("cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
                 expected, 32);
    ASSERT_MEM_EQ(out, expected, 32);
}

/* NIST Example: one million 'a' characters */
TEST(sha256_million_a) {
    char *msg = malloc(1000000);
    ASSERT_NOT_NULL(msg);
    memset(msg, 'a', 1000000);
    uint8_t out[32];
    forgo_crypto_sha256(msg, 1000000, out);
    free(msg);
    uint8_t expected[32];
    hex_to_bytes("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
                 expected, 32);
    ASSERT_MEM_EQ(out, expected, 32);
}

/* Single byte */
TEST(sha256_single_byte) {
    uint8_t byte = 0xbd;
    uint8_t out[32];
    forgo_crypto_sha256(&byte, 1, out);
    uint8_t expected[32];
    hex_to_bytes("68325720aabd7c82f30f554b313d0570c95accbb7dc4b5aae11204c08ffe732b",
                 expected, 32);
    ASSERT_MEM_EQ(out, expected, 32);
}

/* Exactly 55 bytes (one block, max payload before needing second block) */
TEST(sha256_55_bytes) {
    uint8_t msg[55];
    memset(msg, 0x41, 55); /* 55 'A's */
    uint8_t out[32];
    forgo_crypto_sha256(msg, 55, out);
    /* Verify it doesn't crash and produces 32 bytes - boundary test */
    ASSERT(out[0] != 0 || out[1] != 0); /* extremely unlikely to be all zeros */
}

/* Exactly 56 bytes (forces second block for padding) */
TEST(sha256_56_bytes) {
    uint8_t msg[56];
    memset(msg, 0x42, 56);
    uint8_t out[32];
    forgo_crypto_sha256(msg, 56, out);
    ASSERT(out[0] != 0 || out[1] != 0);
}

/* Exactly 64 bytes (full single block, padding in second) */
TEST(sha256_64_bytes) {
    uint8_t msg[64];
    memset(msg, 0x43, 64);
    uint8_t out[32];
    forgo_crypto_sha256(msg, 64, out);
    ASSERT(out[0] != 0 || out[1] != 0);
}

/* ========================================================================= */
/*  SHA-512 (FIPS 180-4)                                                     */
/* ========================================================================= */

/* NIST Example: empty string */
TEST(sha512_empty) {
    uint8_t out[64];
    forgo_crypto_sha512("", 0, out);
    uint8_t expected[64];
    hex_to_bytes("cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
                 "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
                 expected, 64);
    ASSERT_MEM_EQ(out, expected, 64);
}

/* NIST Example: "abc" */
TEST(sha512_abc) {
    uint8_t out[64];
    forgo_crypto_sha512("abc", 3, out);
    uint8_t expected[64];
    hex_to_bytes("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                 "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                 expected, 64);
    ASSERT_MEM_EQ(out, expected, 64);
}

/* NIST Example: 896-bit (112-byte) message */
TEST(sha512_896bit) {
    const char *msg = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
                      "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    uint8_t out[64];
    forgo_crypto_sha512(msg, strlen(msg), out);
    uint8_t expected[64];
    hex_to_bytes("8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
                 "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
                 expected, 64);
    ASSERT_MEM_EQ(out, expected, 64);
}

/* NIST Example: one million 'a' characters */
TEST(sha512_million_a) {
    char *msg = malloc(1000000);
    ASSERT_NOT_NULL(msg);
    memset(msg, 'a', 1000000);
    uint8_t out[64];
    forgo_crypto_sha512(msg, 1000000, out);
    free(msg);
    uint8_t expected[64];
    hex_to_bytes("e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
                 "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
                 expected, 64);
    ASSERT_MEM_EQ(out, expected, 64);
}

/* SHA-512 block boundary: 111 bytes (max before needing 2nd block) */
TEST(sha512_111_bytes) {
    uint8_t msg[111];
    memset(msg, 0x44, 111);
    uint8_t out[64];
    forgo_crypto_sha512(msg, 111, out);
    ASSERT(out[0] != 0 || out[1] != 0);
}

/* SHA-512 block boundary: 112 bytes (forces second block) */
TEST(sha512_112_bytes) {
    uint8_t msg[112];
    memset(msg, 0x45, 112);
    uint8_t out[64];
    forgo_crypto_sha512(msg, 112, out);
    ASSERT(out[0] != 0 || out[1] != 0);
}

/* SHA-512 block boundary: 128 bytes (exactly one full block) */
TEST(sha512_128_bytes) {
    uint8_t msg[128];
    memset(msg, 0x46, 128);
    uint8_t out[64];
    forgo_crypto_sha512(msg, 128, out);
    ASSERT(out[0] != 0 || out[1] != 0);
}

/* ========================================================================= */
/*  HMAC-SHA256 (RFC 4231)                                                   */
/* ========================================================================= */

/* RFC 4231 Test Case 1 */
TEST(hmac_sha256_rfc4231_tc1) {
    uint8_t key[20], data[8], out[32], expected[32];
    memset(key, 0x0b, 20);
    memcpy(data, "Hi There", 8);
    hex_to_bytes("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                 expected, 32);
    forgo_crypto_hmac_sha256(key, 20, data, 8, out);
    ASSERT_MEM_EQ(out, expected, 32);
}

/* RFC 4231 Test Case 2: "Jefe" / "what do ya want for nothing?" */
TEST(hmac_sha256_rfc4231_tc2) {
    const char *key_str = "Jefe";
    const char *data_str = "what do ya want for nothing?";
    uint8_t out[32], expected[32];
    hex_to_bytes("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                 expected, 32);
    forgo_crypto_hmac_sha256((const uint8_t *)key_str, 4,
                   (const uint8_t *)data_str, 28, out);
    ASSERT_MEM_EQ(out, expected, 32);
}

/* RFC 4231 Test Case 3: key=0xaa*20, data=0xdd*50 */
TEST(hmac_sha256_rfc4231_tc3) {
    uint8_t key[20], data[50], out[32], expected[32];
    memset(key, 0xaa, 20);
    memset(data, 0xdd, 50);
    hex_to_bytes("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
                 expected, 32);
    forgo_crypto_hmac_sha256(key, 20, data, 50, out);
    ASSERT_MEM_EQ(out, expected, 32);
}

/* RFC 4231 Test Case 4: key=0x01..0x19 (25 bytes), data=0xcd*50 */
TEST(hmac_sha256_rfc4231_tc4) {
    uint8_t key[25], data[50], out[32], expected[32];
    for (int i = 0; i < 25; i++) key[i] = (uint8_t)(i + 1);
    memset(data, 0xcd, 50);
    hex_to_bytes("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
                 expected, 32);
    forgo_crypto_hmac_sha256(key, 25, data, 50, out);
    ASSERT_MEM_EQ(out, expected, 32);
}

/* RFC 4231 Test Case 6: key=0xaa*131, data="Test Using Larger..." (long key) */
TEST(hmac_sha256_rfc4231_tc6) {
    uint8_t key[131], out[32], expected[32];
    memset(key, 0xaa, 131);
    const char *data = "Test Using Larger Than Block-Size Key - Hash Key First";
    hex_to_bytes("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                 expected, 32);
    forgo_crypto_hmac_sha256(key, 131, (const uint8_t *)data, strlen(data), out);
    ASSERT_MEM_EQ(out, expected, 32);
}

/* RFC 4231 Test Case 7: long key + long data */
TEST(hmac_sha256_rfc4231_tc7) {
    uint8_t key[131], out[32], expected[32];
    memset(key, 0xaa, 131);
    const char *data = "This is a test using a larger than block-size key and a "
                       "larger than block-size data. The key needs to be hashed "
                       "before being used by the HMAC algorithm.";
    hex_to_bytes("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
                 expected, 32);
    forgo_crypto_hmac_sha256(key, 131, (const uint8_t *)data, strlen(data), out);
    ASSERT_MEM_EQ(out, expected, 32);
}

/* HMAC with empty data */
TEST(hmac_sha256_empty_data) {
    uint8_t key[32], out[32];
    memset(key, 0x42, 32);
    forgo_crypto_hmac_sha256(key, 32, (const uint8_t *)"", 0, out);
    /* Just verify it doesn't crash and produces output */
    ASSERT(out[0] != 0 || out[1] != 0 || out[2] != 0);
}

/* ========================================================================= */
/*  Ed25519 (RFC 8032 Section 7.1)                                           */
/* ========================================================================= */

/* RFC 8032 Test Vector 1: empty message */
TEST(ed25519_rfc8032_tv1) {
    uint8_t seed[32];
    hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                 seed, 32);

    ForgoEd25519Key key;
    ASSERT_EQ(forgo_crypto_ed25519_from_seed(&key, seed), 0);

    uint8_t expected_pub[32];
    hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                 expected_pub, 32);
    ASSERT_MEM_EQ(key.pubkey, expected_pub, 32);

    uint8_t sig[64];
    ASSERT_EQ(forgo_crypto_ed25519_sign(&key, "", 0, sig), 0);

    uint8_t expected_sig[64];
    hex_to_bytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                 "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
                 expected_sig, 64);
    ASSERT_MEM_EQ(sig, expected_sig, 64);

    ASSERT_EQ(forgo_crypto_ed25519_verify(key.pubkey, "", 0, sig), 0);
}

/* RFC 8032 Test Vector 2: single byte 0x72 */
TEST(ed25519_rfc8032_tv2) {
    uint8_t seed[32];
    hex_to_bytes("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                 seed, 32);

    ForgoEd25519Key key;
    ASSERT_EQ(forgo_crypto_ed25519_from_seed(&key, seed), 0);

    uint8_t expected_pub[32];
    hex_to_bytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                 expected_pub, 32);
    ASSERT_MEM_EQ(key.pubkey, expected_pub, 32);

    uint8_t msg = 0x72;
    uint8_t sig[64];
    ASSERT_EQ(forgo_crypto_ed25519_sign(&key, &msg, 1, sig), 0);

    uint8_t expected_sig[64];
    hex_to_bytes("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                 "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
                 expected_sig, 64);
    ASSERT_MEM_EQ(sig, expected_sig, 64);

    ASSERT_EQ(forgo_crypto_ed25519_verify(key.pubkey, &msg, 1, sig), 0);
}

/* RFC 8032 Test Vector 3: two-byte message */
TEST(ed25519_rfc8032_tv3) {
    uint8_t seed[32];
    hex_to_bytes("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                 seed, 32);

    ForgoEd25519Key key;
    ASSERT_EQ(forgo_crypto_ed25519_from_seed(&key, seed), 0);

    uint8_t expected_pub[32];
    hex_to_bytes("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                 expected_pub, 32);
    ASSERT_MEM_EQ(key.pubkey, expected_pub, 32);

    uint8_t msg[2] = {0xaf, 0x82};
    uint8_t sig[64];
    ASSERT_EQ(forgo_crypto_ed25519_sign(&key, msg, 2, sig), 0);

    uint8_t expected_sig[64];
    hex_to_bytes("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                 "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
                 expected_sig, 64);
    ASSERT_MEM_EQ(sig, expected_sig, 64);

    ASSERT_EQ(forgo_crypto_ed25519_verify(key.pubkey, msg, 2, sig), 0);
}

/* RFC 8032 Test Vector 1024: 1023-byte message */
TEST(ed25519_rfc8032_1024) {
    uint8_t seed[32];
    hex_to_bytes("f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
                 seed, 32);

    ForgoEd25519Key key;
    ASSERT_EQ(forgo_crypto_ed25519_from_seed(&key, seed), 0);

    uint8_t expected_pub[32];
    hex_to_bytes("278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
                 expected_pub, 32);
    ASSERT_MEM_EQ(key.pubkey, expected_pub, 32);
}

/* Verify fails with tampered message */
TEST(ed25519_verify_tampered_message) {
    ForgoEd25519Key key;
    ASSERT_EQ(forgo_crypto_ed25519_keygen(&key), 0);

    const char *msg = "authentic message";
    uint8_t sig[64];
    ASSERT_EQ(forgo_crypto_ed25519_sign(&key, msg, strlen(msg), sig), 0);

    /* Verify original (0 = success) */
    ASSERT_EQ(forgo_crypto_ed25519_verify(key.pubkey, msg, strlen(msg), sig), 0);

    /* Tampered message must fail (non-zero = failure) */
    const char *bad = "tampered message!";
    ASSERT_NEQ(forgo_crypto_ed25519_verify(key.pubkey, bad, strlen(bad), sig), 0);
}

/* Verify fails with tampered signature */
TEST(ed25519_verify_tampered_signature) {
    ForgoEd25519Key key;
    ASSERT_EQ(forgo_crypto_ed25519_keygen(&key), 0);

    const char *msg = "sign me";
    uint8_t sig[64];
    ASSERT_EQ(forgo_crypto_ed25519_sign(&key, msg, strlen(msg), sig), 0);

    /* Flip a bit in the signature */
    sig[0] ^= 0x01;
    ASSERT_NEQ(forgo_crypto_ed25519_verify(key.pubkey, msg, strlen(msg), sig), 0);
}

/* Verify fails with wrong public key */
TEST(ed25519_verify_wrong_key) {
    ForgoEd25519Key key1, key2;
    ASSERT_EQ(forgo_crypto_ed25519_keygen(&key1), 0);
    ASSERT_EQ(forgo_crypto_ed25519_keygen(&key2), 0);

    const char *msg = "hello";
    uint8_t sig[64];
    ASSERT_EQ(forgo_crypto_ed25519_sign(&key1, msg, strlen(msg), sig), 0);

    /* Verify with key2 must fail */
    ASSERT_NEQ(forgo_crypto_ed25519_verify(key2.pubkey, msg, strlen(msg), sig), 0);
}

/* PEM round-trip: save then load */
TEST(ed25519_pem_roundtrip) {
    ForgoEd25519Key key1;
    ASSERT_EQ(forgo_crypto_ed25519_keygen(&key1), 0);

    const char *path = "/tmp/test_ed25519.pem";
    ASSERT_EQ(forgo_crypto_ed25519_save_pem(&key1, path), 0);

    ForgoEd25519Key key2;
    ASSERT_EQ(forgo_crypto_ed25519_load_pem(&key2, path), 0);

    ASSERT_MEM_EQ(key1.seed, key2.seed, 32);
    ASSERT_MEM_EQ(key1.pubkey, key2.pubkey, 32);

    /* Sign with loaded key, verify with original pubkey */
    const char *msg = "roundtrip test";
    uint8_t sig[64];
    ASSERT_EQ(forgo_crypto_ed25519_sign(&key2, msg, strlen(msg), sig), 0);
    ASSERT_EQ(forgo_crypto_ed25519_verify(key1.pubkey, msg, strlen(msg), sig), 0);

    remove(path);
}

/* PEM load with bad path */
TEST(ed25519_pem_bad_path) {
    ForgoEd25519Key key;
    ASSERT_NEQ(forgo_crypto_ed25519_load_pem(&key, "/nonexistent/path.pem"), 0);
}

/* keygen produces unique keys */
TEST(ed25519_keygen_unique) {
    ForgoEd25519Key k1, k2;
    ASSERT_EQ(forgo_crypto_ed25519_keygen(&k1), 0);
    ASSERT_EQ(forgo_crypto_ed25519_keygen(&k2), 0);
    /* Seeds must differ (probability of collision is 2^-256) */
    ASSERT(memcmp(k1.seed, k2.seed, 32) != 0);
}

/* ========================================================================= */
/*  CSPRNG                                                                   */
/* ========================================================================= */

TEST(random_bytes_basic) {
    uint8_t buf[64];
    memset(buf, 0, 64);
    ASSERT_EQ(forgo_crypto_random_bytes(buf, 64), 0);
    /* Check it's not all zeros (probability 2^-512) */
    int nonzero = 0;
    for (int i = 0; i < 64; i++) if (buf[i] != 0) nonzero++;
    ASSERT(nonzero > 0);
}

TEST(random_bytes_different) {
    uint8_t a[32], b[32];
    ASSERT_EQ(forgo_crypto_random_bytes(a, 32), 0);
    ASSERT_EQ(forgo_crypto_random_bytes(b, 32), 0);
    ASSERT(memcmp(a, b, 32) != 0);
}

TEST(random_bytes_zero_len) {
    uint8_t buf[1] = {0x42};
    ASSERT_EQ(forgo_crypto_random_bytes(buf, 0), 0);
    ASSERT_EQ(buf[0], 0x42); /* should be untouched */
}

TEST(random_bytes_single) {
    uint8_t buf = 0;
    ASSERT_EQ(forgo_crypto_random_bytes(&buf, 1), 0);
    /* Just ensure no crash; any value is valid */
}

/* ========================================================================= */
/*  Constant-time comparison                                                 */
/* ========================================================================= */

TEST(constant_time_cmp_equal) {
    uint8_t a[16], b[16];
    memset(a, 0xAB, 16);
    memset(b, 0xAB, 16);
    ASSERT_EQ(forgo_crypto_constant_time_cmp(a, b, 16), 0);
}

TEST(constant_time_cmp_differ_first) {
    uint8_t a[16], b[16];
    memset(a, 0xAB, 16);
    memset(b, 0xAB, 16);
    b[0] = 0x00;
    ASSERT_NEQ(forgo_crypto_constant_time_cmp(a, b, 16), 0);
}

TEST(constant_time_cmp_differ_last) {
    uint8_t a[16], b[16];
    memset(a, 0xAB, 16);
    memset(b, 0xAB, 16);
    b[15] = 0x00;
    ASSERT_NEQ(forgo_crypto_constant_time_cmp(a, b, 16), 0);
}

TEST(constant_time_cmp_empty) {
    ASSERT_EQ(forgo_crypto_constant_time_cmp("", "", 0), 0);
}

TEST(constant_time_cmp_single_byte) {
    uint8_t a = 0xFF, b = 0xFF, c = 0x00;
    ASSERT_EQ(forgo_crypto_constant_time_cmp(&a, &b, 1), 0);
    ASSERT_NEQ(forgo_crypto_constant_time_cmp(&a, &c, 1), 0);
}

/* ========================================================================= */
/*  Secure wipe                                                              */
/* ========================================================================= */

TEST(wipe_zeroes_memory) {
    uint8_t buf[64];
    memset(buf, 0xFF, 64);
    forgo_crypto_wipe(buf, 64);
    for (int i = 0; i < 64; i++)
        ASSERT_EQ(buf[i], 0);
}

TEST(wipe_partial) {
    uint8_t buf[16];
    memset(buf, 0xFF, 16);
    forgo_crypto_wipe(buf, 8);
    for (int i = 0; i < 8; i++) ASSERT_EQ(buf[i], 0);
    for (int i = 8; i < 16; i++) ASSERT_EQ(buf[i], 0xFF);
}

/* ========================================================================= */
/*  SHA-1                                                                    */
/* ========================================================================= */

/* RFC 3174 test vector: "abc" */
TEST(sha1_abc) {
    uint8_t out[20];
    forgo_crypto_sha1("abc", 3, out);
    uint8_t expected[20];
    hex_to_bytes("a9993e364706816aba3e25717850c26c9cd0d89d", expected, 20);
    ASSERT_MEM_EQ(out, expected, 20);
}

TEST(sha1_empty) {
    uint8_t out[20];
    forgo_crypto_sha1("", 0, out);
    uint8_t expected[20];
    hex_to_bytes("da39a3ee5e6b4b0d3255bfef95601890afd80709", expected, 20);
    ASSERT_MEM_EQ(out, expected, 20);
}

/* ========================================================================= */
/*  HMAC-SHA1                                                                */
/* ========================================================================= */

/* RFC 2202 test case 1 */
TEST(hmac_sha1_rfc2202_tc1) {
    uint8_t key[20];
    memset(key, 0x0b, 20);
    uint8_t out[20];
    forgo_crypto_hmac_sha1(key, 20, (const uint8_t *)"Hi There", 8, out);
    uint8_t expected[20];
    hex_to_bytes("b617318655057264e28bc0b6fb378c8ef146be00", expected, 20);
    ASSERT_MEM_EQ(out, expected, 20);
}

/* RFC 2202 test case 2 */
TEST(hmac_sha1_rfc2202_tc2) {
    uint8_t out[20];
    forgo_crypto_hmac_sha1((const uint8_t *)"Jefe", 4,
                                (const uint8_t *)"what do ya want for nothing?",
                                28, out);
    uint8_t expected[20];
    hex_to_bytes("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79", expected, 20);
    ASSERT_MEM_EQ(out, expected, 20);
}

/* ========================================================================= */
/*  ChaCha20-Poly1305 AEAD                                                   */
/* ========================================================================= */

TEST(chacha20poly1305_roundtrip) {
    uint8_t key[32], nonce[12];
    forgo_crypto_random_bytes(key, 32);
    forgo_crypto_random_bytes(nonce, 12);

    const char *plaintext = "Hello, forgo!";
    size_t pt_len = strlen(plaintext);
    uint8_t ct[64], tag[16], decrypted[64];

    ASSERT_EQ(forgo_crypto_chacha20poly1305_seal(
        key, nonce, (const uint8_t *)plaintext, pt_len,
        NULL, 0, ct, tag), 0);

    ASSERT_EQ(forgo_crypto_chacha20poly1305_open(
        key, nonce, ct, pt_len, NULL, 0, tag, decrypted), 0);

    ASSERT_MEM_EQ(decrypted, plaintext, pt_len);
}

TEST(chacha20poly1305_tampered_ciphertext) {
    uint8_t key[32], nonce[12];
    forgo_crypto_random_bytes(key, 32);
    forgo_crypto_random_bytes(nonce, 12);

    const char *plaintext = "Secret data";
    size_t pt_len = strlen(plaintext);
    uint8_t ct[64], tag[16], decrypted[64];

    forgo_crypto_chacha20poly1305_seal(
        key, nonce, (const uint8_t *)plaintext, pt_len,
        NULL, 0, ct, tag);

    ct[0] ^= 0xFF; /* tamper */
    ASSERT_EQ(forgo_crypto_chacha20poly1305_open(
        key, nonce, ct, pt_len, NULL, 0, tag, decrypted), -1);
}

TEST(chacha20poly1305_tampered_tag) {
    uint8_t key[32], nonce[12];
    forgo_crypto_random_bytes(key, 32);
    forgo_crypto_random_bytes(nonce, 12);

    const char *plaintext = "Secret data";
    size_t pt_len = strlen(plaintext);
    uint8_t ct[64], tag[16], decrypted[64];

    forgo_crypto_chacha20poly1305_seal(
        key, nonce, (const uint8_t *)plaintext, pt_len,
        NULL, 0, ct, tag);

    tag[0] ^= 0xFF;
    ASSERT_EQ(forgo_crypto_chacha20poly1305_open(
        key, nonce, ct, pt_len, NULL, 0, tag, decrypted), -1);
}

TEST(chacha20poly1305_with_aad) {
    uint8_t key[32], nonce[12];
    forgo_crypto_random_bytes(key, 32);
    forgo_crypto_random_bytes(nonce, 12);

    const char *plaintext = "encrypted payload";
    const char *aad = "authenticated header";
    size_t pt_len = strlen(plaintext);
    size_t aad_len = strlen(aad);
    uint8_t ct[64], tag[16], decrypted[64];

    ASSERT_EQ(forgo_crypto_chacha20poly1305_seal(
        key, nonce, (const uint8_t *)plaintext, pt_len,
        (const uint8_t *)aad, aad_len, ct, tag), 0);

    ASSERT_EQ(forgo_crypto_chacha20poly1305_open(
        key, nonce, ct, pt_len, (const uint8_t *)aad, aad_len,
        tag, decrypted), 0);

    ASSERT_MEM_EQ(decrypted, plaintext, pt_len);
}

/* ========================================================================= */
/*  TOTP                                                                     */
/* ========================================================================= */

/* RFC 4226 / RFC 6238 — HOTP/TOTP test vector verification */
TEST(totp_rfc6238_sha1) {
    const uint8_t key[] = "12345678901234567890";
    /* Time = 59, T0 = 0, step = 30 => counter = 1 => code 287082 */
    char code[7];
    ASSERT_EQ(forgo_crypto_totp_generate(key, 20, 59, code), 0);
    ASSERT_STR_EQ(code, "287082");
}

TEST(totp_verify_correct) {
    const uint8_t key[] = "12345678901234567890";
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 59, 1, "287082", 0, NULL), 0);
}

TEST(totp_verify_wrong_code) {
    const uint8_t key[] = "12345678901234567890";
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 59, 1, "000000", 0, NULL), -1);
}

TEST(totp_verify_window) {
    const uint8_t key[] = "12345678901234567890";
    /* Generate at time=59, verify at time=89 (within window=1 => +-30s) */
    char code[7];
    forgo_crypto_totp_generate(key, 20, 59, code);
    /* At time 89, counter=2, code at counter=1 should still be in window */
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 89, 1, code, 0, NULL), 0);
}

TEST(totp_verify_invalid_length) {
    const uint8_t key[] = "12345678901234567890";
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 59, 1, "12345", 0, NULL), -1);
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 59, 1, "1234567", 0, NULL), -1);
}

/* RFC 6238 §5.2 — TOTP codes MUST NOT be accepted more than once */
TEST(totp_replay_rejects_same_step) {
    /* A code used once must not be accepted again at the same time step */
    const uint8_t key[] = "12345678901234567890";
    /* time=59 → step=1 */
    char code[7];
    forgo_crypto_totp_generate(key, 20, 59, code);

    /* First use succeeds, returns matched step */
    uint64_t matched = 0;
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 59, 1, code, 0, &matched), 0);
    ASSERT_EQ(matched, 1); /* step = 59/30 = 1 */

    /* Second use with last_step=1 is rejected */
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 59, 1, code, matched, NULL), -1);
    /* Still rejected a few seconds later in the same step */
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 55, 1, code, matched, NULL), -1);
}

TEST(totp_replay_allows_next_step) {
    /* After using a code at step N, a code for step N+1 must succeed */
    const uint8_t key[] = "12345678901234567890";
    char code1[7], code2[7];
    /* step 1 (time=30..59), step 2 (time=60..89) */
    forgo_crypto_totp_generate(key, 20, 45, code1);  /* step 1 */
    forgo_crypto_totp_generate(key, 20, 75, code2);  /* step 2 */

    uint64_t step = 0;
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 45, 1, code1, 0, &step), 0);
    ASSERT_EQ(step, 1);

    /* code2 at step 2 succeeds because 2 > last_step(1) */
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 75, 1, code2, step, &step), 0);
    ASSERT_EQ(step, 2);

    /* code1 (step 1) is now rejected even via window overlap */
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 45, 1, code1, step, NULL), -1);
}

/* RFC 6238 §5.2 — replay guard must track the actual matched step, not wall clock */
TEST(totp_replay_window_overlap) {
    /*
     * The window allows codes from step-1..step+1.
     * If a code for step+1 is accepted (via window) at time step N,
     * the matched step must be step+1 (not N), preventing reuse.
     */
    const uint8_t key[] = "12345678901234567890";
    /* Generate code for step 2 (time=60..89) */
    char code_step2[7];
    forgo_crypto_totp_generate(key, 20, 75, code_step2); /* step 2 */

    /* Verify at time=45 (step 1) — code_step2 is in window (step+1=2) */
    uint64_t matched = 0;
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 45, 1, code_step2, 0, &matched), 0);
    ASSERT_EQ(matched, 2); /* matched the actual step, not now/30 */

    /* Now at time=75 (step 2 itself), the same code is rejected because
       matched_step=2 was recorded as last_step */
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 75, 1, code_step2, matched, NULL), -1);

    /* Even at time=90 (step 3), where step 2 would be in the window,
       it's still rejected because 2 <= last_step(2) */
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 90, 1, code_step2, matched, NULL), -1);
}

TEST(totp_replay_matched_step_tracks_actual) {
    /*
     * Verify that matched_step reflects which step actually matched,
     * not the caller's current time step. This is critical for
     * preventing replay when a future-window code is used early.
     */
    const uint8_t key[] = "12345678901234567890";
    char code_step0[7], code_step1[7], code_step2[7];
    forgo_crypto_totp_generate(key, 20, 15, code_step0); /* step 0 */
    forgo_crypto_totp_generate(key, 20, 45, code_step1); /* step 1 */
    forgo_crypto_totp_generate(key, 20, 75, code_step2); /* step 2 */

    /* At time=45 (step 1), use code for step 0 (accepted via window) */
    uint64_t step = 0;
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 45, 1, code_step0, 0, &step), 0);
    ASSERT_EQ(step, 0); /* matched step 0, not step 1 */

    /* code_step1 (step 1) still works because 1 > 0 */
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 45, 1, code_step1, step, &step), 0);
    ASSERT_EQ(step, 1);

    /* code_step0 is now permanently rejected */
    ASSERT_EQ(forgo_crypto_totp_verify(key, 20, 45, 1, code_step0, step, NULL), -1);
}

/* ========================================================================= */
/*  Main                                                                     */
/* ========================================================================= */

/* ========================================================================= */
/*  Standards, and what is no longer accepted                                */
/* ========================================================================= */

/* RFC 8439 section 2.8.2 */
TEST(chacha20poly1305_rfc8439) {
    const char *text = "Ladies and Gentlemen of the class of '99: If I could "
                       "offer you only one tip for the future, sunscreen would "
                       "be it.";
    uint8_t key[32], nonce[12], aad[12], want[114], want_tag[16];
    for (int i = 0; i < 32; i++)
        key[i] = (uint8_t)(0x80 + i);
    hex_to_bytes("070000004041424344454647", nonce, 12);
    hex_to_bytes("50515253c0c1c2c3c4c5c6c7", aad, 12);
    hex_to_bytes("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                 "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                 "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                 "3ff4def08e4b7a9de576d26586cec64b6116", want, 114);
    hex_to_bytes("1ae10b594f09e26a7e902ecbd0600691", want_tag, 16);
    uint8_t ct[114], tag[16], pt[114];
    ASSERT_EQ(forgo_crypto_chacha20poly1305_seal(
                  key, nonce, (const uint8_t *)text, 114, aad, 12, ct, tag), 0);
    ASSERT_MEM_EQ(ct, want, 114);
    ASSERT_MEM_EQ(tag, want_tag, 16);
    ASSERT_EQ(forgo_crypto_chacha20poly1305_open(key, nonce, ct, 114, aad, 12,
                                                 tag, pt), 0);
    ASSERT_MEM_EQ(pt, text, 114);
}

/* A record written before libsodium was used */
TEST(legacy_record_is_read) {
    uint8_t master[32], key[32], nonce[12], ct[20], tag[16], pt[21] = {0};
    for (int i = 0; i < 32; i++)
        master[i] = (uint8_t)i;
    const char *label = "forgo:email-encrypt";
    forgo_crypto_hmac_sha256(master, 32, (const uint8_t *)label, strlen(label), key);
    memset(nonce, 0xa1, 12);
    hex_to_bytes("8e457a859928e066ebf4097c0d8553044e89caa3", ct, 20);
    hex_to_bytes("da1248efa88985397328adee248bb9e0", tag, 16);
    ASSERT_EQ(forgo_crypto_legacy_open(key, nonce, ct, 20, tag, pt), 0);
    ASSERT_STR_EQ((char *)pt, "Old.User@example.com");
    /* It isn't a standard one, and a changed one is refused */
    ASSERT(forgo_crypto_chacha20poly1305_open(key, nonce, ct, 20, NULL, 0, tag, pt) != 0);
    for (int i = 0; i < 20; i++) {
        ct[i] ^= 1;
        ASSERT_EQ(forgo_crypto_legacy_open(key, nonce, ct, 20, tag, pt), -1);
        ct[i] ^= 1;
    }
}

/* S + L verifies too if S isn't checked: a second signature for one message */
TEST(attack_on_ed25519_malleability) {
    static const uint8_t L[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
                                  0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
                                  [31] = 0x10};
    ForgoEd25519Key key;
    uint8_t sig[64];
    ASSERT_EQ(forgo_crypto_ed25519_keygen(&key), 0);
    ASSERT_EQ(forgo_crypto_ed25519_sign(&key, "m", 1, sig), 0);
    ASSERT_EQ(forgo_crypto_ed25519_verify(key.pubkey, "m", 1, sig), 0);
    unsigned carry = 0;
    for (int i = 0; i < 32; i++) {
        carry += (unsigned)sig[32 + i] + L[i];
        sig[32 + i] = (uint8_t)carry;
        carry >>= 8;
    }
    ASSERT(forgo_crypto_ed25519_verify(key.pubkey, "m", 1, sig) != 0);
}

TEST(key_from_base64_is_exact) {
    uint8_t k[32];
    ASSERT_EQ(forgo_crypto_key_from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", k), 0);
    ASSERT_EQ(k[31], 31);
    ASSERT_EQ(forgo_crypto_key_from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\n", k), 0);
    ASSERT_EQ(forgo_crypto_key_from_base64("__________________________________________8", k), 0);
    ASSERT_EQ(k[0], 255);
    ASSERT_EQ(forgo_crypto_key_from_base64("", k), -1);
    ASSERT_EQ(forgo_crypto_key_from_base64("dGVzdA==", k), -1); /* 4 bytes */
    ASSERT_EQ(forgo_crypto_key_from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gIQ==", k), -1);
    ASSERT_EQ(forgo_crypto_key_from_base64("not base64! AwQFBgcICQoLDA0ODxAREhMUFRYXGBka", k), -1);
}

TEST(private_key_file_is_private) {
    const char *path = "/tmp/test_forgo_private.pem";
    unlink(path);
    ForgoEd25519Key key, back;
    ASSERT_EQ(forgo_crypto_ed25519_keygen(&key), 0);
    mode_t old = umask(0);
    ASSERT_EQ(forgo_crypto_ed25519_save_pem(&key, path), 0);
    umask(old);
    struct stat st;
    ASSERT_EQ(stat(path, &st), 0);
    ASSERT_EQ(st.st_mode & 0777, 0600);
    ASSERT_EQ(forgo_crypto_ed25519_load_pem(&back, path), 0);
    ASSERT_MEM_EQ(back.pubkey, key.pubkey, 32);
    unlink(path);
    ASSERT_EQ(forgo_crypto_ed25519_save_pem(&key, "/nonexistent/key.pem"), -1);
}

int main(void) {
    fprintf(stderr, "\n=== forgo_crypto tests ===\n\n");

    /* SHA-256 */
    RUN(sha256_empty);
    RUN(sha256_abc);
    RUN(sha256_448bit);
    RUN(sha256_896bit);
    RUN(sha256_million_a);
    RUN(sha256_single_byte);
    RUN(sha256_55_bytes);
    RUN(sha256_56_bytes);
    RUN(sha256_64_bytes);

    /* SHA-512 */
    RUN(sha512_empty);
    RUN(sha512_abc);
    RUN(sha512_896bit);
    RUN(sha512_million_a);
    RUN(sha512_111_bytes);
    RUN(sha512_112_bytes);
    RUN(sha512_128_bytes);

    /* HMAC-SHA256 */
    RUN(hmac_sha256_rfc4231_tc1);
    RUN(hmac_sha256_rfc4231_tc2);
    RUN(hmac_sha256_rfc4231_tc3);
    RUN(hmac_sha256_rfc4231_tc4);
    RUN(hmac_sha256_rfc4231_tc6);
    RUN(hmac_sha256_rfc4231_tc7);
    RUN(hmac_sha256_empty_data);

    /* Ed25519 */
    RUN(ed25519_rfc8032_tv1);
    RUN(ed25519_rfc8032_tv2);
    RUN(ed25519_rfc8032_tv3);
    RUN(ed25519_rfc8032_1024);
    RUN(ed25519_verify_tampered_message);
    RUN(ed25519_verify_tampered_signature);
    RUN(ed25519_verify_wrong_key);
    RUN(ed25519_pem_roundtrip);
    RUN(ed25519_pem_bad_path);
    RUN(ed25519_keygen_unique);

    /* CSPRNG */
    RUN(random_bytes_basic);
    RUN(random_bytes_different);
    RUN(random_bytes_zero_len);
    RUN(random_bytes_single);

    /* Constant-time comparison */
    RUN(constant_time_cmp_equal);
    RUN(constant_time_cmp_differ_first);
    RUN(constant_time_cmp_differ_last);
    RUN(constant_time_cmp_empty);
    RUN(constant_time_cmp_single_byte);

    /* Secure wipe */
    RUN(wipe_zeroes_memory);
    RUN(wipe_partial);

    /* SHA-1 */
    RUN(sha1_abc);
    RUN(sha1_empty);

    /* HMAC-SHA1 */
    RUN(hmac_sha1_rfc2202_tc1);
    RUN(hmac_sha1_rfc2202_tc2);

    /* ChaCha20-Poly1305 */
    RUN(chacha20poly1305_roundtrip);
    RUN(chacha20poly1305_tampered_ciphertext);
    RUN(chacha20poly1305_tampered_tag);
    RUN(chacha20poly1305_with_aad);

    /* TOTP */
    RUN(totp_rfc6238_sha1);
    RUN(totp_verify_correct);
    RUN(totp_verify_wrong_code);
    RUN(totp_verify_window);
    RUN(totp_verify_invalid_length);
    RUN(totp_replay_rejects_same_step);
    RUN(totp_replay_allows_next_step);
    RUN(totp_replay_window_overlap);
    RUN(totp_replay_matched_step_tracks_actual);
    RUN(chacha20poly1305_rfc8439);
    RUN(legacy_record_is_read);
    RUN(attack_on_ed25519_malleability);
    RUN(key_from_base64_is_exact);
    RUN(private_key_file_is_private);

    return test_summary();
}
