/*
    test_forgo_auth_vault.c
    -----------------------
    Unit tests for forgo_auth_vault: what is encrypted in the store, whose key
    it is, and encrypting it anew. Runs on each store.
*/

#include "test_framework.h"
#include "test_store.h"
#include "forgo_auth_util.h"
#include "forgo_auth_vault.h"
#include "forgo_crypto.h"

#include <string.h>
#include <time.h>

static uint8_t K1[32], K2[32];
static char g_why[512];

static void keys(void) {
    for (int i = 0; i < 32; i++) {
        K1[i] = (uint8_t)i;
        K2[i] = (uint8_t)(100 + i);
    }
}

static ForgoAuthStoreUser user(const char *id) {
    ForgoAuthStoreUser u = {0};
    snprintf(u.user_id, sizeof(u.user_id), "%s", id);
    snprintf(u.username, sizeof(u.username), "%s", id);
    u.status = FORGO_AUTH_STORE_USER_ACTIVE;
    u.created_at = time(NULL);
    return u;
}

static int open_with(ForgoAuthVault *v, ForgoAuthStore *st, const uint8_t *key,
                     const uint8_t *old) {
    g_why[0] = '\0';
    return forgo_auth_vault_open_store(v, st, key, old, 0, g_why, sizeof(g_why));
}

/* Exactly as the version before libsodium wrote it with K1, for "CODE0000" to
   "CODE0009", the last of which is used */
static ForgoAuthStoreUser old_user(const char *id) {
    ForgoAuthStoreUser u = user(id);
    u.has_email = 1;
    u.email_verified = 1;
    forgo_crypto_sha256("olduser@example.com", 19, u.email_hash);
    memset(u.email_nonce, 0xa1, 12);
    u.email_enc_len = 20;
    hex_to_bytes("8e457a859928e066ebf4097c0d8553044e89caa3", u.email_enc, 20);
    hex_to_bytes("da1248efa88985397328adee248bb9e0", u.email_tag, 16);
    memset(u.totp_nonce, 0xa2, 12);
    u.totp_secret_enc_len = 20;
    hex_to_bytes("6e49e053c895e290167a464ebdc2847ce3643457", u.totp_secret_enc, 20);
    hex_to_bytes("5f0808e25378f356fe4cd5c7148884ec", u.totp_tag, 16);
    memset(u.recovery_nonce, 0xa3, 12);
    u.recovery_codes_enc_len = 320;
    hex_to_bytes("472a25f282333ba20c11c42870e5d4cabe7536826d8221970a7cc7c978795f38ce9ad3f8"
                 "3ff2795f139fc35993b29fa8c969897cd383492f74b94f429879f77122925c74f38f69c4"
                 "dfcdd5ac2add102411d023998deb81c2d0488865ad58e74081ee4fb8ad0bc93cf01caa86"
                 "534c586fdc9bafb76317d1097a758667c1a190f58d5ba4b538ae696fedda644a4dbe4258"
                 "db8c6849c7fb0f0850e36f89379a1a5744de99aae206d172f302f653b8f17e8c2abaaf7e"
                 "602426270092a91da2403d9e0f40d9164131d1dae118f397db730de3b61e4690dc2d4188"
                 "3c267c62cfeaf7e60d80c43bc49e1f46399e498dd4af76d16c49f5762248263e41a548eb"
                 "3b48a1b7d46a7ed3537a839e344c2e9527753fee07ab652c44e0c7b0d501deb889e40beb"
                 "cb1e2967658aa64136c1da5f69827649925e83346ea80b833f8dc2380fddebac",
                 u.recovery_codes_enc, 320);
    hex_to_bytes("32fa217d6ef1e43d707b13506a0874fd", u.recovery_tag, 16);
    u.recovery_used_mask = 1 << 9;
    return u;
}

/* The secrets of old_user, and that nothing else changed */
static void check_old_user(const ForgoAuthVault *v, ForgoAuthStore *st, const char *id) {
    const ForgoAuthStoreUser *found = st->ops->find_user(st, id);
    ASSERT_NOT_NULL(found);
    const ForgoAuthStoreUser u = *found;
    char email[256];
    ASSERT_EQ(forgo_auth_vault_get_email(v, &u, email), 0);
    ASSERT_STR_EQ(email, "Old.User@example.com");
    uint8_t secret[64];
    size_t len;
    ASSERT_EQ(forgo_auth_vault_get_totp(v, &u, secret, &len), 0);
    ASSERT_EQ(len, 20);
    ASSERT_MEM_EQ(secret, "12345678901234567890", 20);
    ASSERT_EQ(forgo_auth_vault_find_code(v, &u, "CODE0003"), 3);
    ASSERT_EQ(forgo_auth_vault_find_code(v, &u, "CODE0009"), -1); /* used */
    ASSERT_EQ(forgo_auth_vault_find_code(v, &u, "CODE0010"), -1);
    uint8_t hash[32];
    ASSERT_EQ(forgo_auth_vault_email_hash(v, "Old.User@example.com", hash), 0);
    found = st->ops->find_user_by_email_hash(st, hash);
    ASSERT(found && strcmp(found->user_id, id) == 0);
    ASSERT_EQ(u.email_verified, 1);
    ASSERT_EQ(u.status, FORGO_AUTH_STORE_USER_ACTIVE);
    ASSERT_STR_EQ(u.username, id);
}

TEST(vault_fields_open_for_their_user_only) {
    ForgoAuthVault v, other;
    forgo_auth_vault_init(&v, K1);
    forgo_auth_vault_init(&other, K2);
    ForgoAuthStoreUser a = user("usr_a"), b = user("usr_b");
    char codes[FORGO_AUTH_VAULT_CODES][FORGO_AUTH_VAULT_CODE_LEN + 1], out[256];
    uint8_t secret[64];
    size_t len;
    ASSERT_EQ(forgo_auth_vault_set_email(&v, &a, "A.b+c@Example.com"), 0);
    ASSERT_EQ(forgo_auth_vault_set_totp(&v, &a, (const uint8_t *)"secret", 6), 0);
    ASSERT_EQ(forgo_auth_vault_new_codes(&v, &a, codes), 0);

    ASSERT_EQ(forgo_auth_vault_get_email(&v, &a, out), 0);
    ASSERT_STR_EQ(out, "A.b+c@Example.com");
    ASSERT_EQ(forgo_auth_vault_get_totp(&v, &a, secret, &len), 0);
    ASSERT_EQ(len, 6);
    for (int i = 0; i < FORGO_AUTH_VAULT_CODES; i++)
        ASSERT_EQ(forgo_auth_vault_find_code(&v, &a, codes[i]), i);
    ASSERT_EQ(forgo_auth_vault_find_code(&v, &a, "AAAAAAAA"), -1);
    ASSERT_EQ(forgo_auth_vault_find_code(&v, &a, ""), -1);

    /* With another key */
    ASSERT_EQ(forgo_auth_vault_get_email(&other, &a, out), -1);
    ASSERT_STR_EQ(out, "");
    /* Someone who can write to the database gives a user another's secret */
    b = a;
    snprintf(b.user_id, sizeof(b.user_id), "usr_b");
    ASSERT_EQ(forgo_auth_vault_get_email(&v, &b, out), -1);
    ASSERT_EQ(forgo_auth_vault_get_totp(&v, &b, secret, &len), -1);
    ASSERT_EQ(forgo_auth_vault_find_code(&v, &b, codes[0]), -1);
}

TEST(vault_refuses_what_is_no_address) {
    ForgoAuthVault v;
    forgo_auth_vault_init(&v, K1);
    ForgoAuthStoreUser a = user("usr_a");
    ASSERT_EQ(forgo_auth_vault_set_email(&v, &a, "nobody"), -1);
    ASSERT_EQ(a.has_email, 0);
    ASSERT_EQ(a.email_enc_len, 0);
    ForgoAuthStoreUser nameless = user("");
    ASSERT_EQ(forgo_auth_vault_set_email(&v, &nameless, "a@b.example"), -1);
}

TEST(vault_pending_secret_is_for_one_session) {
    ForgoAuthVault v;
    forgo_auth_vault_init(&v, K1);
    char hex[FORGO_AUTH_VAULT_PENDING_HEX];
    uint8_t out[20];
    ASSERT_EQ(forgo_auth_vault_seal_pending(&v, "s1", (const uint8_t *)"12345678901234567890", hex), 0);
    ASSERT_EQ(forgo_auth_vault_open_pending(&v, "s1", hex, out), 0);
    ASSERT_MEM_EQ(out, "12345678901234567890", 20);
    ASSERT(forgo_auth_vault_open_pending(&v, "s2", hex, out) != 0);
    ASSERT(forgo_auth_vault_open_pending(&v, "s1", "", out) != 0);
}

TEST(vault_old_records_are_converted) {
    ForgoAuthStore *st = test_store_create();
    ForgoAuthStoreUser u = old_user("usr_old"), plain = user("usr_plain");
    ASSERT_EQ(st->ops->add_user(st, &u), 0);
    ASSERT_EQ(st->ops->add_user(st, &plain), 0);
    ForgoAuthVault v;
    ASSERT_EQ(open_with(&v, st, K1, NULL), 0);
    check_old_user(&v, st, "usr_old");
    ASSERT_NOT_NULL(st->ops->find_user(st, "usr_plain"));

    /* The next start changes nothing */
    const ForgoAuthStoreUser before = *st->ops->find_user(st, "usr_old");
    ASSERT_EQ(open_with(&v, st, K1, NULL), 0);
    ASSERT_MEM_EQ(st->ops->find_user(st, "usr_old")->email_nonce, before.email_nonce, 12);
    st->ops->destroy(st);
}

TEST(vault_wrong_key_changes_nothing) {
    ForgoAuthStore *st = test_store_create();
    ForgoAuthStoreUser u = old_user("usr_old");
    ASSERT_EQ(st->ops->add_user(st, &u), 0);
    ForgoAuthVault v;
    ASSERT_EQ(open_with(&v, st, K2, NULL), -1);
    ASSERT(strstr(g_why, "opens none") != NULL);
    ASSERT_MEM_EQ(st->ops->find_user(st, "usr_old")->email_tag, u.email_tag, 16);
    ASSERT_EQ(open_with(&v, st, K1, NULL), 0);
    ASSERT_EQ(open_with(&v, st, K2, NULL), -1);
    ASSERT(strstr(g_why, "another key") != NULL);
    forgo_auth_vault_init(&v, K1);
    check_old_user(&v, st, "usr_old");
    st->ops->destroy(st);
}

TEST(vault_key_is_changed) {
    ForgoAuthStore *st = test_store_create();
    ForgoAuthStoreUser u = old_user("usr_old");
    ASSERT_EQ(st->ops->add_user(st, &u), 0);
    ForgoAuthVault v;
    ASSERT_EQ(open_with(&v, st, K1, NULL), 0);
    uint8_t wrong[32] = {7};
    ASSERT_EQ(open_with(&v, st, K2, wrong), -1);
    ASSERT_EQ(open_with(&v, st, K2, K1), 0);
    check_old_user(&v, st, "usr_old");
    ASSERT_EQ(open_with(&v, st, K2, K1), 0); /* _OLD is still set */
    ASSERT_EQ(open_with(&v, st, K2, NULL), 0);
    ASSERT_EQ(open_with(&v, st, K1, NULL), -1);
    st->ops->destroy(st);

    /* From the old version and to a new key in one step */
    st = test_store_create();
    ASSERT_EQ(st->ops->add_user(st, &u), 0);
    ASSERT_EQ(open_with(&v, st, K2, K1), 0);
    check_old_user(&v, st, "usr_old");
    st->ops->destroy(st);
}

/* A change from K1 to K2 that stopped after the first of two users */
static void interrupted(ForgoAuthStore *st) {
    ForgoAuthVault v1, v2;
    forgo_auth_vault_init(&v1, K1);
    forgo_auth_vault_init(&v2, K2);
    ForgoAuthStoreUser a = user("usr_a"), b = user("usr_b");
    forgo_auth_vault_set_email(&v2, &a, "a@example.com");
    forgo_auth_vault_set_email(&v1, &b, "b@example.com");
    char change[80];
    snprintf(change, sizeof(change), "%s>%s", v1.id, v2.id);
    ASSERT_EQ(st->ops->add_user(st, &a), 0);
    ASSERT_EQ(st->ops->add_user(st, &b), 0);
    ASSERT_EQ(st->ops->set_setting(st, "encryption_key", change, ""), 0);
}

TEST(vault_goes_on_after_an_interruption) {
    ForgoAuthStore *st = test_store_create();
    interrupted(st);
    ForgoAuthVault v;
    uint8_t K3[32] = {3};
    /* Neither back to the old key alone, nor on to a third */
    ASSERT_EQ(open_with(&v, st, K1, NULL), -1);
    ASSERT(strstr(g_why, "interrupted") != NULL);
    ASSERT_EQ(open_with(&v, st, K3, K1), -1);
    ASSERT_EQ(open_with(&v, st, K1, K2), -1);
    ASSERT_EQ(open_with(&v, st, K2, NULL), -1);
    ASSERT_EQ(open_with(&v, st, K2, K1), 0);
    char out[256];
    ASSERT_EQ(forgo_auth_vault_get_email(&v, st->ops->find_user(st, "usr_a"), out), 0);
    ASSERT_STR_EQ(out, "a@example.com");
    ASSERT_EQ(forgo_auth_vault_get_email(&v, st->ops->find_user(st, "usr_b"), out), 0);
    ASSERT_STR_EQ(out, "b@example.com");
    ASSERT_EQ(open_with(&v, st, K2, NULL), 0);
    st->ops->destroy(st);
}

TEST(vault_loses_no_record_silently) {
    ForgoAuthStore *st = test_store_create();
    ForgoAuthStoreUser u = old_user("usr_old"), lost = old_user("usr_lost");
    lost.email_tag[0] ^= 1;
    lost.email_hash[0] ^= 1;
    ASSERT_EQ(st->ops->add_user(st, &u), 0);
    ASSERT_EQ(st->ops->add_user(st, &lost), 0);
    ForgoAuthVault v;
    ASSERT_EQ(open_with(&v, st, K1, NULL), -1);
    ASSERT(strstr(g_why, "1 records") != NULL);
    ASSERT_EQ(forgo_auth_vault_open_store(&v, st, K1, NULL, 1, g_why, sizeof(g_why)), 0);
    check_old_user(&v, st, "usr_old");
    const ForgoAuthStoreUser now = *st->ops->find_user(st, "usr_lost");
    ASSERT_MEM_EQ(now.email_enc, lost.email_enc, 20);
    ASSERT_MEM_EQ(now.email_tag, lost.email_tag, 16);
    uint8_t secret[64];
    size_t len;
    ASSERT_EQ(forgo_auth_vault_get_totp(&v, &now, secret, &len), 0);
    ASSERT_EQ(open_with(&v, st, K1, NULL), 0);
    st->ops->destroy(st);
}

TEST(store_reseals_only_what_it_was) {
    ForgoAuthStore *st = test_store_create();
    ForgoAuthStoreUser u = old_user("usr_old");
    ASSERT_EQ(st->ops->add_user(st, &u), 0);
    ForgoAuthStoreUser before = *st->ops->find_user(st, "usr_old"), after = before;
    memset(after.totp_nonce, 9, 12);
    ASSERT_EQ(st->ops->reseal_user(st, &before, &after), 0);
    ASSERT_EQ(st->ops->reseal_user(st, &before, &after), -1);
    ASSERT_EQ(st->ops->find_user(st, "usr_old")->totp_nonce[0], 9);
    char id[128], none[128];
    ASSERT_EQ(st->ops->next_user_id(st, "", id, sizeof(id)), 1);
    ASSERT_STR_EQ(id, "usr_old");
    ASSERT_EQ(st->ops->next_user_id(st, id, none, sizeof(none)), 0);
    char value[80];
    ASSERT_EQ(st->ops->get_setting(st, "x", value, sizeof(value)), 0);
    ASSERT_EQ(st->ops->set_setting(st, "x", "1", ""), 0);
    ASSERT_EQ(st->ops->set_setting(st, "x", "2", ""), -1);
    ASSERT_EQ(st->ops->set_setting(st, "x", "2", "1"), 0);
    ASSERT_EQ(st->ops->get_setting(st, "x", value, sizeof(value)), 1);
    ASSERT_STR_EQ(value, "2");
    st->ops->destroy(st);
}

int main(void) {
    printf("\n=== forgo_auth_vault tests ===\n\n");
    keys();
    RUN(vault_fields_open_for_their_user_only);
    RUN(vault_refuses_what_is_no_address);
    RUN(vault_pending_secret_is_for_one_session);
    RUN(vault_old_records_are_converted);
    RUN(vault_wrong_key_changes_nothing);
    RUN(vault_key_is_changed);
    RUN(vault_goes_on_after_an_interruption);
    RUN(vault_loses_no_record_silently);
    RUN(store_reseals_only_what_it_was);

    return test_summary();
}
