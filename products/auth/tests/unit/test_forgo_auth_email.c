/*
    test_forgo_auth_email.c
    -----------------------
    Unit tests for forgo_auth_email: HMAC-based stateless token
    generation and validation.
*/

#include "test_framework.h"
#include "forgo_auth_email.h"
#include "forgo_crypto.h"

#include <string.h>
#include <stdint.h>

/* ---- Test fixtures ---- */

static const char *TEST_USER_ID = "usr_abc123";
static const char *TEST_PURPOSE = "verify";
static const char *TEST_EMAIL   = "alice@example.com";

/* Fixed 32-byte HMAC key for deterministic tests */
static void test_key(uint8_t key[32]) {
    for (int i = 0; i < 32; i++)
        key[i] = (uint8_t)(0x42 + i);
}

/* Compute SHA-256 hash of test email */
static void test_email_hash(uint8_t hash[32]) {
    forgo_crypto_sha256(TEST_EMAIL, strlen(TEST_EMAIL), hash);
}

/* ========================================================================= */
/*  Token generate returns non-zero length                                   */
/* ========================================================================= */

TEST(token_generate_returns_nonzero_length) {
    uint8_t key[32], email_hash[32];
    test_key(key);
    test_email_hash(email_hash);

    char token[512];
    size_t len = forgo_auth_email_token_generate(
        TEST_USER_ID, TEST_PURPOSE, email_hash, 300, key, token, sizeof(token));
    ASSERT(len > 0);
}

/* ========================================================================= */
/*  Token validate succeeds with correct purpose/email/key                   */
/* ========================================================================= */

TEST(token_validate_correct) {
    uint8_t key[32], email_hash[32];
    test_key(key);
    test_email_hash(email_hash);

    char token[512];
    size_t len = forgo_auth_email_token_generate(
        TEST_USER_ID, TEST_PURPOSE, email_hash, 300, key, token, sizeof(token));
    ASSERT(len > 0);
    token[len] = '\0';

    char user_id_out[128] = {0};
    int rc = forgo_auth_email_token_validate(
        token, TEST_PURPOSE, email_hash, key, user_id_out, sizeof(user_id_out));
    ASSERT_EQ(rc, 0);
}

/* ========================================================================= */
/*  Token validate rejects wrong purpose                                     */
/* ========================================================================= */

TEST(token_validate_wrong_purpose) {
    uint8_t key[32], email_hash[32];
    test_key(key);
    test_email_hash(email_hash);

    char token[512];
    size_t len = forgo_auth_email_token_generate(
        TEST_USER_ID, TEST_PURPOSE, email_hash, 300, key, token, sizeof(token));
    ASSERT(len > 0);
    token[len] = '\0';

    char user_id_out[128] = {0};
    int rc = forgo_auth_email_token_validate(
        token, "recover", email_hash, key, user_id_out, sizeof(user_id_out));
    ASSERT_EQ(rc, -1);
}

/* ========================================================================= */
/*  Token validate rejects wrong email hash                                  */
/* ========================================================================= */

TEST(token_validate_wrong_email) {
    uint8_t key[32], email_hash[32];
    test_key(key);
    test_email_hash(email_hash);

    char token[512];
    size_t len = forgo_auth_email_token_generate(
        TEST_USER_ID, TEST_PURPOSE, email_hash, 300, key, token, sizeof(token));
    ASSERT(len > 0);
    token[len] = '\0';

    /* Compute a different email hash */
    uint8_t wrong_hash[32];
    const char *wrong_email = "bob@example.com";
    forgo_crypto_sha256(wrong_email, strlen(wrong_email), wrong_hash);

    char user_id_out[128] = {0};
    int rc = forgo_auth_email_token_validate(
        token, TEST_PURPOSE, wrong_hash, key, user_id_out, sizeof(user_id_out));
    ASSERT_EQ(rc, -1);
}

/* ========================================================================= */
/*  Token validate rejects wrong key                                         */
/* ========================================================================= */

TEST(token_validate_wrong_key) {
    uint8_t key[32], email_hash[32];
    test_key(key);
    test_email_hash(email_hash);

    char token[512];
    size_t len = forgo_auth_email_token_generate(
        TEST_USER_ID, TEST_PURPOSE, email_hash, 300, key, token, sizeof(token));
    ASSERT(len > 0);
    token[len] = '\0';

    /* Different key */
    uint8_t wrong_key[32];
    memset(wrong_key, 0xFF, 32);

    char user_id_out[128] = {0};
    int rc = forgo_auth_email_token_validate(
        token, TEST_PURPOSE, email_hash, wrong_key,
        user_id_out, sizeof(user_id_out));
    ASSERT_EQ(rc, -1);
}

/* ========================================================================= */
/*  Token validate rejects expired token (ttl=0)                             */
/* ========================================================================= */

TEST(token_validate_expired) {
    uint8_t key[32], email_hash[32];
    test_key(key);
    test_email_hash(email_hash);

    /* Generate with ttl=-1 so expiry is in the past */
    char token[512];
    size_t len = forgo_auth_email_token_generate(
        TEST_USER_ID, TEST_PURPOSE, email_hash, -1, key, token, sizeof(token));
    ASSERT(len > 0);
    token[len] = '\0';

    char user_id_out[128] = {0};
    int rc = forgo_auth_email_token_validate(
        token, TEST_PURPOSE, email_hash, key, user_id_out, sizeof(user_id_out));
    ASSERT_EQ(rc, -1);
}

/* ========================================================================= */
/*  Token validate rejects garbage/empty input                               */
/* ========================================================================= */

TEST(token_validate_garbage) {
    uint8_t key[32], email_hash[32];
    test_key(key);
    test_email_hash(email_hash);

    char user_id_out[128] = {0};

    /* Empty string */
    ASSERT_EQ(forgo_auth_email_token_validate(
        "", TEST_PURPOSE, email_hash, key, user_id_out, sizeof(user_id_out)), -1);

    /* NULL token */
    ASSERT_EQ(forgo_auth_email_token_validate(
        NULL, TEST_PURPOSE, email_hash, key, user_id_out, sizeof(user_id_out)), -1);

    /* Random garbage */
    ASSERT_EQ(forgo_auth_email_token_validate(
        "not-a-valid-token!!!", TEST_PURPOSE, email_hash, key,
        user_id_out, sizeof(user_id_out)), -1);

    /* Base64-ish but wrong structure */
    ASSERT_EQ(forgo_auth_email_token_validate(
        "YWJj", TEST_PURPOSE, email_hash, key,
        user_id_out, sizeof(user_id_out)), -1);
}

/* ========================================================================= */
/*  Token validate returns correct user_id                                   */
/* ========================================================================= */

TEST(token_validate_returns_user_id) {
    uint8_t key[32], email_hash[32];
    test_key(key);
    test_email_hash(email_hash);

    char token[512];
    size_t len = forgo_auth_email_token_generate(
        TEST_USER_ID, TEST_PURPOSE, email_hash, 300, key, token, sizeof(token));
    ASSERT(len > 0);
    token[len] = '\0';

    char user_id_out[128] = {0};
    int rc = forgo_auth_email_token_validate(
        token, TEST_PURPOSE, email_hash, key, user_id_out, sizeof(user_id_out));
    ASSERT_EQ(rc, 0);
    ASSERT_STR_EQ(user_id_out, TEST_USER_ID);
}

/* ========================================================================= */
/*  Round-trip: generate then validate                                       */
/* ========================================================================= */

TEST(token_roundtrip) {
    uint8_t key[32], email_hash[32];
    test_key(key);
    test_email_hash(email_hash);

    const char *purposes[] = {"verify", "recover", "email_change"};
    const char *user_ids[] = {"usr_1", "usr_long_id_12345", "u"};

    for (int i = 0; i < 3; i++) {
        char token[512];
        size_t len = forgo_auth_email_token_generate(
            user_ids[i], purposes[i], email_hash, 600, key,
            token, sizeof(token));
        ASSERT(len > 0);
        token[len] = '\0';

        char user_id_out[128] = {0};
        int rc = forgo_auth_email_token_validate(
            token, purposes[i], email_hash, key,
            user_id_out, sizeof(user_id_out));
        ASSERT_EQ(rc, 0);
        ASSERT_STR_EQ(user_id_out, user_ids[i]);
    }
}

/* ========================================================================= */
/*  Main                                                                     */
/* ========================================================================= */

int main(void) {
    fprintf(stderr, "\n=== forgo_auth_email tests ===\n\n");

    RUN(token_generate_returns_nonzero_length);
    RUN(token_validate_correct);
    RUN(token_validate_wrong_purpose);
    RUN(token_validate_wrong_email);
    RUN(token_validate_wrong_key);
    RUN(token_validate_expired);
    RUN(token_validate_garbage);
    RUN(token_validate_returns_user_id);
    RUN(token_roundtrip);

    return test_summary();
}
