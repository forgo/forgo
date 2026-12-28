/*
    test_forgo_auth_util.c
    -----------
    Unit tests for forgo_auth_util: FNV-1a, constant-time compare,
    email normalization.
*/

#include "test_framework.h"
#include "forgo_auth_util.h"

#include <string.h>
#include <stdint.h>

/* ========================================================================= */
/*  FNV-1a Hash                                                              */
/* ========================================================================= */

TEST(fnv1a_empty) {
    ASSERT_EQ(forgo_auth_util_fnv1a(""), 2166136261u);
}

TEST(fnv1a_a) {
    ASSERT_EQ(forgo_auth_util_fnv1a("a"), 0xe40c292cu);
}

TEST(fnv1a_foobar) {
    ASSERT_EQ(forgo_auth_util_fnv1a("foobar"), 0xbf9cf968u);
}

TEST(fnv1a_consistency) {
    uint32_t h1 = forgo_auth_util_fnv1a("test-string-12345");
    uint32_t h2 = forgo_auth_util_fnv1a("test-string-12345");
    ASSERT_EQ(h1, h2);
}

TEST(fnv1a_avalanche) {
    uint32_t h1 = forgo_auth_util_fnv1a("abc");
    uint32_t h2 = forgo_auth_util_fnv1a("abd");
    ASSERT_NEQ(h1, h2);
}

/* ========================================================================= */
/*  Constant-time compare                                                    */
/* ========================================================================= */

TEST(util_ct_compare_equal) {
    ASSERT_EQ(forgo_auth_util_constant_time_compare("abcdef", "abcdef", 6), 0);
}

TEST(util_ct_compare_differ) {
    ASSERT_NEQ(forgo_auth_util_constant_time_compare("abcdef", "abcdeg", 6), 0);
}

TEST(util_ct_compare_empty) {
    ASSERT_EQ(forgo_auth_util_constant_time_compare("", "", 0), 0);
}

TEST(util_ct_compare_binary) {
    uint8_t a[] = {0x00, 0xFF, 0x80, 0x01};
    uint8_t b[] = {0x00, 0xFF, 0x80, 0x01};
    ASSERT_EQ(forgo_auth_util_constant_time_compare(a, b, 4), 0);
    b[2] = 0x81;
    ASSERT_NEQ(forgo_auth_util_constant_time_compare(a, b, 4), 0);
}

/* ========================================================================= */
/*  Email Normalization                                                      */
/* ========================================================================= */

TEST(email_norm_lowercase) {
    char out[256];
    ASSERT_EQ(forgo_auth_util_normalize_email("Alice@Example.COM", out, sizeof(out)), 0);
    ASSERT_STR_EQ(out, "alice@example.com");
}

TEST(email_norm_gmail_dots) {
    char out[256];
    ASSERT_EQ(forgo_auth_util_normalize_email("a.l.i.c.e@gmail.com", out, sizeof(out)), 0);
    ASSERT_STR_EQ(out, "alice@gmail.com");
}

TEST(email_norm_gmail_plus) {
    char out[256];
    ASSERT_EQ(forgo_auth_util_normalize_email("alice+spam@gmail.com", out, sizeof(out)), 0);
    ASSERT_STR_EQ(out, "alice@gmail.com");
}

TEST(email_norm_gmail_dots_plus) {
    char out[256];
    ASSERT_EQ(forgo_auth_util_normalize_email("a.li.ce+tag@Gmail.com", out, sizeof(out)), 0);
    ASSERT_STR_EQ(out, "alice@gmail.com");
}

TEST(email_norm_googlemail) {
    char out[256];
    ASSERT_EQ(forgo_auth_util_normalize_email("bob@googlemail.com", out, sizeof(out)), 0);
    ASSERT_STR_EQ(out, "bob@gmail.com");
}

TEST(email_norm_googlemail_dots) {
    char out[256];
    ASSERT_EQ(forgo_auth_util_normalize_email("b.o.b@googlemail.com", out, sizeof(out)), 0);
    ASSERT_STR_EQ(out, "bob@gmail.com");
}

TEST(email_norm_plus_other) {
    char out[256];
    ASSERT_EQ(forgo_auth_util_normalize_email("alice+spam@example.com", out, sizeof(out)), 0);
    ASSERT_STR_EQ(out, "alice@example.com");
}

TEST(email_norm_dots_other) {
    char out[256];
    ASSERT_EQ(forgo_auth_util_normalize_email("first.last@example.com", out, sizeof(out)), 0);
    ASSERT_STR_EQ(out, "first.last@example.com");
}

TEST(email_norm_no_at) {
    char out[256];
    ASSERT_EQ(forgo_auth_util_normalize_email("nope", out, sizeof(out)), -1);
}

TEST(email_norm_empty) {
    char out[256];
    ASSERT_EQ(forgo_auth_util_normalize_email("", out, sizeof(out)), -1);
}

TEST(email_norm_null) {
    char out[256];
    ASSERT_EQ(forgo_auth_util_normalize_email(NULL, out, sizeof(out)), -1);
}

TEST(email_norm_at_start) {
    char out[256];
    ASSERT_EQ(forgo_auth_util_normalize_email("@domain.com", out, sizeof(out)), -1);
}

TEST(email_norm_at_end) {
    char out[256];
    ASSERT_EQ(forgo_auth_util_normalize_email("user@", out, sizeof(out)), -1);
}

TEST(email_norm_multiple_at) {
    char out[256];
    ASSERT_EQ(forgo_auth_util_normalize_email("user@sub@domain.com", out, sizeof(out)), -1);
}

TEST(email_that_would_change_a_mail_command) {
    const char *bad[] = {"a>\r\nRCPT TO:<b@c.example", "a@b.example\nBcc: x", "a b@c.example",
                         "<a@b.example>", "a\"b@c.example", "a@b.example,c@d.example",
                         "\xc3\xa9@b.example", "@b", "a@", ""};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char out[256];
        ASSERT_EQ(forgo_auth_util_is_email(bad[i]), 0);
        ASSERT_EQ(forgo_auth_util_normalize_email(bad[i], out, sizeof(out)), -1);
    }
    ASSERT_EQ(forgo_auth_util_is_email("first.last+tag@sub.example.com"), 1);
    ASSERT_EQ(forgo_auth_util_is_email("o'brien@example.com"), 1);
}

TEST(plain_text) {
    const char *good[] = {"", "Ann", "Zo\xc3\xab", "\xe6\x9d\x8e", "\xf0\x9f\x98\x80", "a\"b\\c"};
    const char *bad[] = {"a\nb", "a\tb", "\x7f", "\x01", "\xc3", "\xc0\xaf", "\xe0\x80\x80",
                         "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xff", "\xc2\x85", "\xe6\x9d"};
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++)
        ASSERT_EQ(forgo_auth_util_is_plain_text(good[i]), 1);
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        ASSERT_EQ(forgo_auth_util_is_plain_text(bad[i]), 0);
}

/* ========================================================================= */
/*  Username Validation                                                      */
/* ========================================================================= */

TEST(username_valid_simple) {
    ASSERT_EQ(forgo_auth_util_validate_username("alice", NULL, 0), 0);
}

TEST(username_valid_with_underscore) {
    ASSERT_EQ(forgo_auth_util_validate_username("alice_bob", NULL, 0), 0);
}

TEST(username_valid_with_digits) {
    ASSERT_EQ(forgo_auth_util_validate_username("user123", NULL, 0), 0);
}

TEST(username_valid_single_char) {
    ASSERT_EQ(forgo_auth_util_validate_username("a", NULL, 0), 0);
}

TEST(username_invalid_empty) {
    ASSERT_EQ(forgo_auth_util_validate_username("", NULL, 0), -1);
}

TEST(username_invalid_null) {
    ASSERT_EQ(forgo_auth_util_validate_username(NULL, NULL, 0), -1);
}

TEST(username_invalid_starts_digit) {
    char reason[128];
    ASSERT_EQ(forgo_auth_util_validate_username("1abc", reason, sizeof(reason)), -1);
    ASSERT(strstr(reason, "lowercase letter") != NULL);
}

TEST(username_invalid_starts_underscore) {
    ASSERT_EQ(forgo_auth_util_validate_username("_alice", NULL, 0), -1);
}

TEST(username_invalid_uppercase) {
    ASSERT_EQ(forgo_auth_util_validate_username("Alice", NULL, 0), -1);
}

TEST(username_invalid_spaces) {
    char reason[128];
    ASSERT_EQ(forgo_auth_util_validate_username("lets go", reason, sizeof(reason)), -1);
    ASSERT(strstr(reason, "lowercase") != NULL);
}

TEST(username_invalid_period) {
    ASSERT_EQ(forgo_auth_util_validate_username("lets.go", NULL, 0), -1);
}

TEST(username_invalid_trailing_underscore) {
    char reason[128];
    ASSERT_EQ(forgo_auth_util_validate_username("alice_", reason, sizeof(reason)), -1);
    ASSERT(strstr(reason, "end with") != NULL);
}

TEST(username_invalid_consecutive_underscores) {
    char reason[128];
    ASSERT_EQ(forgo_auth_util_validate_username("a__b", reason, sizeof(reason)), -1);
    ASSERT(strstr(reason, "consecutive") != NULL);
}

TEST(username_invalid_too_long) {
    char reason[128];
    ASSERT_EQ(forgo_auth_util_validate_username(
        "abcdefghijklmnopqrstuvwxyz1234567", reason, sizeof(reason)), -1);
    ASSERT(strstr(reason, "1-32") != NULL);
}

TEST(username_valid_max_length) {
    ASSERT_EQ(forgo_auth_util_validate_username(
        "abcdefghijklmnopqrstuvwxyz123456", NULL, 0), 0);
}

TEST(username_invalid_special_chars) {
    ASSERT_EQ(forgo_auth_util_validate_username("alice@bob", NULL, 0), -1);
    ASSERT_EQ(forgo_auth_util_validate_username("alice!bob", NULL, 0), -1);
    ASSERT_EQ(forgo_auth_util_validate_username("alice-bob", NULL, 0), -1);
}

/* ========================================================================= */
/*  Main                                                                     */
/* ========================================================================= */

static const char *from(const char *peer, const char *xff, const char *trusted) {
    static char ip[64];
    forgo_auth_util_client_ip(peer, xff, trusted, ip, sizeof(ip));
    return ip;
}

TEST(addresses_in_a_list) {
    const char *l = "127.0.0.1, 10.0.0.0/8,192.168.4.0/22, 2001:db8::/33";
    ASSERT_EQ(forgo_auth_util_ip_in("127.0.0.1", l), 1);
    ASSERT_EQ(forgo_auth_util_ip_in("::ffff:127.0.0.1", l), 1);
    ASSERT_EQ(forgo_auth_util_ip_in("127.0.0.2", l), 0);
    ASSERT_EQ(forgo_auth_util_ip_in("10.255.1.2", l), 1);
    ASSERT_EQ(forgo_auth_util_ip_in("11.0.0.1", l), 0);
    ASSERT_EQ(forgo_auth_util_ip_in("192.168.7.9", l), 1);
    ASSERT_EQ(forgo_auth_util_ip_in("192.168.8.1", l), 0);
    ASSERT_EQ(forgo_auth_util_ip_in("2001:db8:7fff::1", l), 1);
    ASSERT_EQ(forgo_auth_util_ip_in("2001:db8:8000::1", l), 0);
    ASSERT_EQ(forgo_auth_util_ip_in("9.9.9.9", "0.0.0.0/0"), 1);
    ASSERT_EQ(forgo_auth_util_ip_in("2001::1", "0.0.0.0/0"), 0);
    ASSERT_EQ(forgo_auth_util_ip_in("1.1.1.1", ""), 0);
    ASSERT_EQ(forgo_auth_util_ip_in("1.1.1.1", "10.0.0.0/33"), -1);
    ASSERT_EQ(forgo_auth_util_ip_in("1.1.1.1", "10.0.0.0/"), -1);
    ASSERT_EQ(forgo_auth_util_ip_in("1.1.1.1", "proxy.local"), -1);
    ASSERT_EQ(forgo_auth_util_ip_in("x", "1.1.1.1"), -1);
}

TEST(attack_made_up_client_address) {
    const char *t = "127.0.0.1, 10.0.0.0/8";
    ASSERT_STR_EQ(from("127.0.0.1", NULL, t), "127.0.0.1");
    ASSERT_STR_EQ(from("127.0.0.1", "8.8.8.8", t), "8.8.8.8");
    /* Not through a proxy: nothing it says counts */
    ASSERT_STR_EQ(from("9.9.9.9", "8.8.8.8", t), "9.9.9.9");
    /* What the client sent is before what the proxy added */
    ASSERT_STR_EQ(from("127.0.0.1", "1.2.3.4, 127.0.0.1, 9.9.9.9", t), "9.9.9.9");
    ASSERT_STR_EQ(from("127.0.0.1", "1.2.3.4, 9.9.9.9, 10.1.1.1", t), "9.9.9.9");
    ASSERT_STR_EQ(from("127.0.0.1", "10.2.2.2, 10.1.1.1", t), "10.2.2.2");
    ASSERT_STR_EQ(from("127.0.0.1", "<script>, junk", t), "127.0.0.1");
    ASSERT_STR_EQ(from("127.0.0.1", "", t), "127.0.0.1");
    ASSERT_STR_EQ(from("127.0.0.1", "9.9.9.9:4711", t), "9.9.9.9");
    ASSERT_STR_EQ(from("127.0.0.1", "[2001:db8::1]:80", t), "2001:db8::1");
    ASSERT_STR_EQ(from("127.0.0.1", "8.8.8.8", ""), "127.0.0.1");
}

int main(void) {
    fprintf(stderr, "\n=== forgo_auth_util tests ===\n\n");

    /* FNV-1a */
    RUN(fnv1a_empty);
    RUN(fnv1a_a);
    RUN(fnv1a_foobar);
    RUN(fnv1a_consistency);
    RUN(fnv1a_avalanche);

    /* Constant-time compare */
    RUN(util_ct_compare_equal);
    RUN(util_ct_compare_differ);
    RUN(util_ct_compare_empty);
    RUN(util_ct_compare_binary);

    /* Email normalization */
    RUN(email_norm_lowercase);
    RUN(email_norm_gmail_dots);
    RUN(email_norm_gmail_plus);
    RUN(email_norm_gmail_dots_plus);
    RUN(email_norm_googlemail);
    RUN(email_norm_googlemail_dots);
    RUN(email_norm_plus_other);
    RUN(email_norm_dots_other);
    RUN(email_norm_no_at);
    RUN(email_norm_empty);
    RUN(email_norm_null);
    RUN(email_norm_at_start);
    RUN(email_norm_at_end);
    RUN(email_norm_multiple_at);
    RUN(email_that_would_change_a_mail_command);
    RUN(plain_text);

    /* Username validation */
    RUN(username_valid_simple);
    RUN(username_valid_with_underscore);
    RUN(username_valid_with_digits);
    RUN(username_valid_single_char);
    RUN(username_invalid_empty);
    RUN(username_invalid_null);
    RUN(username_invalid_starts_digit);
    RUN(username_invalid_starts_underscore);
    RUN(username_invalid_uppercase);
    RUN(username_invalid_spaces);
    RUN(username_invalid_period);
    RUN(username_invalid_trailing_underscore);
    RUN(username_invalid_consecutive_underscores);
    RUN(username_invalid_too_long);
    RUN(username_valid_max_length);
    RUN(username_invalid_special_chars);
    RUN(addresses_in_a_list);
    RUN(attack_made_up_client_address);

    return test_summary();
}
