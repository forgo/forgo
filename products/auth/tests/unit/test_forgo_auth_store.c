/*
    test_forgo_auth_store.c
    ------------
    Unit tests for forgo_auth_store: backend CRUD for clients,
    auth codes, device codes, sessions, and revoked tokens.

    By default tests run against the in-memory backend.
    Compile with -DTEST_STORE_SQLITE  to test the SQLite backend.
    Compile with -DTEST_STORE_POSTGRES to test the PostgreSQL backend.
*/

#include "test_framework.h"
#include "test_store.h"
#include "forgo_auth_store_rules.h"

#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <time.h>

static ForgoAuthStore *new_store(void) {
    return test_store_create();
}

/* Helper: make a test client */
static ForgoAuthStoreClient make_client(const char *id) {
    ForgoAuthStoreClient c;
    memset(&c, 0, sizeof(c));
    snprintf(c.client_id, sizeof(c.client_id), "%s", id);
    c.occupied = 1;
    return c;
}

/* ========================================================================= */
/*  Client Operations                                                        */
/* ========================================================================= */

TEST(store_add_find_client) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient c = make_client("test-client");
    c.confidential = 1;
    snprintf(c.redirect_uri, sizeof(c.redirect_uri), "https://example.com/cb");

    ASSERT_EQ(st->ops->put_client(st, &c), 0);

    const ForgoAuthStoreClient *found = st->ops->find_client(st, "test-client");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->client_id, "test-client");
    ASSERT_EQ(found->confidential, 1);
    ASSERT_STR_EQ(found->redirect_uri, "https://example.com/cb");

    st->ops->destroy(st);
}

TEST(store_find_nonexistent_client) {
    ForgoAuthStore *st = new_store();
    ASSERT_NULL(st->ops->find_client(st, "ghost"));
    st->ops->destroy(st);
}

TEST(store_add_duplicate_client) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient c = make_client("dup");
    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    ASSERT_EQ(st->ops->put_client(st, &c), 1); /* duplicate */
    st->ops->destroy(st);
}

TEST(store_remove_client) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient c = make_client("removeme");
    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    ASSERT_NOT_NULL(st->ops->find_client(st, "removeme"));

    ASSERT_EQ(st->ops->remove_client(st, "removeme"), 0);
    ASSERT_NULL(st->ops->find_client(st, "removeme"));

    st->ops->destroy(st);
}

TEST(store_remove_nonexistent_client) {
    ForgoAuthStore *st = new_store();
    ASSERT_EQ(st->ops->remove_client(st, "ghost"), -1);
    st->ops->destroy(st);
}

TEST(store_list_clients) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient a = make_client("alpha");
    ForgoAuthStoreClient b = make_client("beta");
    ForgoAuthStoreClient g = make_client("gamma");
    st->ops->put_client(st, &a);
    st->ops->put_client(st, &b);
    st->ops->put_client(st, &g);

    ForgoAuthStoreClient out[10];
    int count = st->ops->list_clients(st, NULL, out, 10);
    ASSERT_EQ(count, 3);

    st->ops->destroy(st);
}

TEST(store_list_clients_limited) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient a = make_client("a");
    ForgoAuthStoreClient b = make_client("b");
    ForgoAuthStoreClient c = make_client("c");
    st->ops->put_client(st, &a);
    st->ops->put_client(st, &b);
    st->ops->put_client(st, &c);

    ForgoAuthStoreClient out[2];
    int count = st->ops->list_clients(st, NULL, out, 2);
    ASSERT_EQ(count, 2); /* limited by max */

    st->ops->destroy(st);
}

TEST(store_list_empty) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient out[10];
    int count = st->ops->list_clients(st, NULL, out, 10);
    ASSERT_EQ(count, 0);
    st->ops->destroy(st);
}

/* Client with all fields populated */
TEST(store_client_full_fields) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient c = make_client("full");
    c.confidential = 1;
    c.has_secret = 1;
    memset(c.secret_hash, 0xAB, 32);
    c.grant_types = 7; /* all bits */
    snprintf(c.redirect_uri, sizeof(c.redirect_uri), "https://app.example.com/oauth/callback");
    snprintf(c.allowed_scopes, sizeof(c.allowed_scopes), "read write admin");

    ASSERT_EQ(st->ops->put_client(st, &c), 0);

    const ForgoAuthStoreClient *found = st->ops->find_client(st, "full");
    ASSERT_NOT_NULL(found);
    ASSERT_EQ(found->has_secret, 1);
    ASSERT_EQ(found->grant_types, 7);
    ASSERT_STR_EQ(found->allowed_scopes, "read write admin");

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Auth Code Operations                                                     */
/* ========================================================================= */

TEST(store_insert_find_auth_code) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreAuthCode ac_rec = {0}, *ac = &ac_rec;

    snprintf(ac->code, sizeof(ac->code), "test-auth-code-123");
    snprintf(ac->client_id, sizeof(ac->client_id), "test-client");
    ac->expires_at = time(NULL) + 600;
    ASSERT_EQ(st->ops->add_auth_code(st, ac), 0);

    const ForgoAuthStoreAuthCode *found = st->ops->find_auth_code(st, "test-auth-code-123");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->client_id, "test-client");

    st->ops->destroy(st);
}

TEST(store_find_nonexistent_auth_code) {
    ForgoAuthStore *st = new_store();
    ASSERT_NULL(st->ops->find_auth_code(st, "nonexistent"));
    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Device Code Operations                                                   */
/* ========================================================================= */

TEST(store_insert_find_device_code) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreDeviceCode dc_rec = {0}, *dc = &dc_rec;

    snprintf(dc->device_code, sizeof(dc->device_code), "dev-code-abc");
    snprintf(dc->user_code, sizeof(dc->user_code), "ABCD-EFGH");
    snprintf(dc->client_id, sizeof(dc->client_id), "cli-tool");
    dc->expires_at = time(NULL) + 1800;
    ASSERT_EQ(st->ops->add_device_code(st, dc), 0);

    const ForgoAuthStoreDeviceCode *found = st->ops->find_device_code(st, "dev-code-abc");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->user_code, "ABCD-EFGH");

    st->ops->destroy(st);
}

TEST(store_find_device_by_user_code) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreDeviceCode dc_rec = {0}, *dc = &dc_rec;

    snprintf(dc->device_code, sizeof(dc->device_code), "dev-123");
    snprintf(dc->user_code, sizeof(dc->user_code), "WXYZ-1234");
    dc->expires_at = time(NULL) + 1800;
    ASSERT_EQ(st->ops->add_device_code(st, dc), 0);

    const ForgoAuthStoreDeviceCode *found = st->ops->find_device_by_user_code(st, "WXYZ-1234");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->device_code, "dev-123");

    st->ops->destroy(st);
}

TEST(store_find_nonexistent_device_code) {
    ForgoAuthStore *st = new_store();
    ASSERT_NULL(st->ops->find_device_code(st, "ghost"));
    ASSERT_NULL(st->ops->find_device_by_user_code(st, "NOPE-XXXX"));
    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Session Operations                                                       */
/* ========================================================================= */

TEST(store_insert_find_session) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreSession sess_rec = {0}, *sess = &sess_rec;

    snprintf(sess->refresh_token, sizeof(sess->refresh_token), "rt-abc123");
    snprintf(sess->client_id, sizeof(sess->client_id), "web-app");
    snprintf(sess->scope, sizeof(sess->scope), "read write");
    sess->expires_at = time(NULL) + 86400;
    ASSERT_EQ(st->ops->add_session(st, sess), 0);

    const ForgoAuthStoreSession *found = st->ops->find_session(st, "rt-abc123");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->client_id, "web-app");
    ASSERT_STR_EQ(found->scope, "read write");
    ASSERT_EQ(found->revoked, 0);

    st->ops->destroy(st);
}

TEST(store_revoke_session) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreSession sess_rec = {0}, *sess = &sess_rec;
    snprintf(sess->refresh_token, sizeof(sess->refresh_token), "rt-revoke-me");
    sess->expires_at = time(NULL) + 86400;
    ASSERT_EQ(st->ops->add_session(st, sess), 0);

    ASSERT_EQ(st->ops->revoke_session(st, "rt-revoke-me"), 0);

    const ForgoAuthStoreSession *found = st->ops->find_session(st, "rt-revoke-me");
    ASSERT_NOT_NULL(found);
    ASSERT_EQ(found->revoked, 1);

    st->ops->destroy(st);
}

TEST(store_revoke_nonexistent_session) {
    ForgoAuthStore *st = new_store();
    ASSERT_EQ(st->ops->revoke_session(st, "ghost-token"), -1);
    st->ops->destroy(st);
}

TEST(store_find_nonexistent_session) {
    ForgoAuthStore *st = new_store();
    ASSERT_NULL(st->ops->find_session(st, "no-such-token"));
    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Token Revocation Operations                                              */
/* ========================================================================= */

TEST(store_add_check_revoked_token) {
    ForgoAuthStore *st = new_store();
    time_t exp = time(NULL) + 3600;

    ASSERT_EQ(st->ops->add_revoked_token(st, "jti-abc-123", exp), 0);
    ASSERT_EQ(st->ops->is_token_revoked(st, "jti-abc-123"), 1);

    st->ops->destroy(st);
}

TEST(store_not_revoked_token) {
    ForgoAuthStore *st = new_store();
    ASSERT_EQ(st->ops->is_token_revoked(st, "jti-never-added"), 0);
    st->ops->destroy(st);
}

TEST(store_multiple_revoked_tokens) {
    ForgoAuthStore *st = new_store();
    time_t exp = time(NULL) + 3600;

    ASSERT_EQ(st->ops->add_revoked_token(st, "jti-1", exp), 0);
    ASSERT_EQ(st->ops->add_revoked_token(st, "jti-2", exp), 0);
    ASSERT_EQ(st->ops->add_revoked_token(st, "jti-3", exp), 0);

    ASSERT_EQ(st->ops->is_token_revoked(st, "jti-1"), 1);
    ASSERT_EQ(st->ops->is_token_revoked(st, "jti-2"), 1);
    ASSERT_EQ(st->ops->is_token_revoked(st, "jti-3"), 1);
    ASSERT_EQ(st->ops->is_token_revoked(st, "jti-4"), 0);

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Store Lifecycle                                                          */
/* ========================================================================= */

TEST(store_create_destroy) {
    ForgoAuthStore *st = new_store();
    ASSERT_NOT_NULL(st);
    ASSERT_NOT_NULL(st->ops);
    st->ops->destroy(st);
    /* No crash = pass */
}

TEST(store_multiple_operations) {
    ForgoAuthStore *st = new_store();

    /* Add clients */
    for (int i = 0; i < 100; i++) {
        char id[32];
        snprintf(id, sizeof(id), "client-%03d", i);
        ForgoAuthStoreClient c = make_client(id);
        ASSERT_EQ(st->ops->put_client(st, &c), 0);
    }

    /* Verify all exist */
    for (int i = 0; i < 100; i++) {
        char id[32];
        snprintf(id, sizeof(id), "client-%03d", i);
        ASSERT_NOT_NULL(st->ops->find_client(st, id));
    }

    /* Remove half */
    for (int i = 0; i < 50; i++) {
        char id[32];
        snprintf(id, sizeof(id), "client-%03d", i);
        ASSERT_EQ(st->ops->remove_client(st, id), 0);
    }

    /* Verify removed */
    for (int i = 0; i < 50; i++) {
        char id[32];
        snprintf(id, sizeof(id), "client-%03d", i);
        ASSERT_NULL(st->ops->find_client(st, id));
    }

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  User Operations                                                          */
/* ========================================================================= */

TEST(store_user_insert_find) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;

    snprintf(u->user_id, sizeof(u->user_id), "usr_abc123");
    snprintf(u->username, sizeof(u->username), "ann");
    snprintf(u->display_name, sizeof(u->display_name), "Ann");
    u->status = FORGO_AUTH_STORE_USER_ACTIVE;
    u->created_at = time(NULL);
    ASSERT_EQ(st->ops->add_user(st, u), 0);

    const ForgoAuthStoreUser *found = st->ops->find_user(st, "usr_abc123");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->username, "ann");
    ASSERT_STR_EQ(found->display_name, "Ann");
    ASSERT_EQ(found->status, FORGO_AUTH_STORE_USER_ACTIVE);

    st->ops->destroy(st);
}

TEST(store_user_find_by_username) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;

    snprintf(u->user_id, sizeof(u->user_id), "usr_xyz789");
    snprintf(u->username, sizeof(u->username), "testuser");
    u->status = FORGO_AUTH_STORE_USER_ACTIVE;
    ASSERT_EQ(st->ops->add_user(st, u), 0);

    const ForgoAuthStoreUser *found = st->ops->find_user_by_username(st, "testuser");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->user_id, "usr_xyz789");

    ASSERT_NULL(st->ops->find_user_by_username(st, "nonexistent"));

    st->ops->destroy(st);
}

TEST(store_user_list) {
    ForgoAuthStore *st = new_store();

    for (int i = 0; i < 3; i++) {
        ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
        char id[32], name[32];
        snprintf(id, sizeof(id), "usr_%d", i);
        snprintf(name, sizeof(name), "user%d", i);
        snprintf(u->user_id, sizeof(u->user_id), "%s", id);
        snprintf(u->username, sizeof(u->username), "%s", name);
        u->status = FORGO_AUTH_STORE_USER_ACTIVE;
        ASSERT_EQ(st->ops->add_user(st, u), 0);
    }

    ForgoAuthStoreUser out[10];
    int count = st->ops->list_users(st, out, 10);
    ASSERT_EQ(count, 3);

    st->ops->destroy(st);
}

TEST(store_user_find_by_email_hash) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;

    snprintf(u->user_id, sizeof(u->user_id), "usr_email1");
    snprintf(u->username, sizeof(u->username), "emailuser");
    u->has_email = 1;
    memset(u->email_hash, 0xAA, 32);
    u->status = FORGO_AUTH_STORE_USER_ACTIVE;
    ASSERT_EQ(st->ops->add_user(st, u), 0);

    /* It isn't theirs until they have verified it */
    ASSERT_NULL(st->ops->find_user_by_email_hash(st, u->email_hash));
    ASSERT_EQ(st->ops->set_email_verified(st, "usr_email1", u->email_hash, 1), 0);
    const ForgoAuthStoreUser *found = st->ops->find_user_by_email_hash(st, u->email_hash);
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->user_id, "usr_email1");

    /* Different hash should not match */
    uint8_t other_hash[32];
    memset(other_hash, 0xBB, 32);
    ASSERT_NULL(st->ops->find_user_by_email_hash(st, other_hash));

    /* has_email=0 should not match */
    ForgoAuthStoreUser u2_rec = {0}, *u2 = &u2_rec;
    snprintf(u2->user_id, sizeof(u2->user_id), "usr_noemail");
    snprintf(u2->username, sizeof(u2->username), "noemail");
    u2->has_email = 0;
    memset(u2->email_hash, 0xCC, 32);
    ASSERT_EQ(st->ops->add_user(st, u2), 0);

    uint8_t cc_hash[32];
    memset(cc_hash, 0xCC, 32);
    ASSERT_NULL(st->ops->find_user_by_email_hash(st, cc_hash));

    st->ops->destroy(st);
}

TEST(store_user_new_status_values) {
    ForgoAuthStore *st = new_store();

    ForgoAuthStoreUser u1_rec = {0}, *u1 = &u1_rec;
    snprintf(u1->user_id, sizeof(u1->user_id), "usr_unverified");
    snprintf(u1->username, sizeof(u1->username), "unverified");
    u1->status = FORGO_AUTH_STORE_USER_EMAIL_UNVERIFIED;
    ASSERT_EQ(st->ops->add_user(st, u1), 0);

    ForgoAuthStoreUser u2_rec = {0}, *u2 = &u2_rec;
    snprintf(u2->user_id, sizeof(u2->user_id), "usr_setup");
    snprintf(u2->username, sizeof(u2->username), "setup");
    u2->status = FORGO_AUTH_STORE_USER_SETUP_REQUIRED;
    ASSERT_EQ(st->ops->add_user(st, u2), 0);

    const ForgoAuthStoreUser *found1 = st->ops->find_user(st, "usr_unverified");
    ASSERT_NOT_NULL(found1);
    ASSERT_EQ(found1->status, FORGO_AUTH_STORE_USER_EMAIL_UNVERIFIED);
    ASSERT_EQ(found1->status, 3);

    const ForgoAuthStoreUser *found2 = st->ops->find_user(st, "usr_setup");
    ASSERT_NOT_NULL(found2);
    ASSERT_EQ(found2->status, FORGO_AUTH_STORE_USER_SETUP_REQUIRED);
    ASSERT_EQ(found2->status, 4);

    st->ops->destroy(st);
}

TEST(store_user_recovery_fields) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;

    snprintf(u->user_id, sizeof(u->user_id), "usr_recovery");
    snprintf(u->username, sizeof(u->username), "recovery");
    u->status = FORGO_AUTH_STORE_USER_ACTIVE;

    /* Set recovery code fields */
    memset(u->recovery_codes_enc, 0xDD, 64);
    u->recovery_codes_enc_len = 64;
    memset(u->recovery_nonce, 0xEE, 12);
    memset(u->recovery_tag, 0xFF, 16);
    u->recovery_used_mask = 0x0005; /* codes 0 and 2 used */
    ASSERT_EQ(st->ops->add_user(st, u), 0);

    const ForgoAuthStoreUser *found = st->ops->find_user(st, "usr_recovery");
    ASSERT_NOT_NULL(found);
    ASSERT_EQ(found->recovery_codes_enc_len, 64);
    ASSERT_EQ(found->recovery_used_mask, 0x0005);
    ASSERT_EQ(found->recovery_codes_enc[0], 0xDD);
    ASSERT_EQ(found->recovery_nonce[0], 0xEE);
    ASSERT_EQ(found->recovery_tag[0], 0xFF);

    st->ops->destroy(st);
}

TEST(store_user_email_verified_field) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;

    snprintf(u->user_id, sizeof(u->user_id), "usr_verified");
    snprintf(u->username, sizeof(u->username), "verified");
    u->email_verified = 1;
    u->has_email = 1;
    ASSERT_EQ(st->ops->add_user(st, u), 0);

    const ForgoAuthStoreUser *found = st->ops->find_user(st, "usr_verified");
    ASSERT_NOT_NULL(found);
    ASSERT_EQ(found->email_verified, 1);
    ASSERT_EQ(found->has_email, 1);

    st->ops->destroy(st);
}

TEST(store_user_remove) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
    snprintf(u->user_id, sizeof(u->user_id), "usr_removeme");
    snprintf(u->username, sizeof(u->username), "removeme");
    ASSERT_EQ(st->ops->add_user(st, u), 0);

    ASSERT_NOT_NULL(st->ops->find_user(st, "usr_removeme"));
    ASSERT_EQ(st->ops->remove_user(st, "usr_removeme"), 0);
    ASSERT_NULL(st->ops->find_user(st, "usr_removeme"));

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Paginated List Queries                                                   */
/* ========================================================================= */

TEST(store_list_users_q_basic) {
    ForgoAuthStore *st = new_store();

    /* Insert 5 users */
    for (int i = 0; i < 5; i++) {
        ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
        char uid[32], uname[32], dname[32];
        snprintf(uid, sizeof(uid), "usr_%d", i);
        snprintf(uname, sizeof(uname), "user%d", i);
        snprintf(dname, sizeof(dname), "User %d", i);
        snprintf(u->user_id, sizeof(u->user_id), "%s", uid);
        snprintf(u->username, sizeof(u->username), "%s", uname);
        snprintf(u->display_name, sizeof(u->display_name), "%s", dname);
        u->status = (i < 3) ? 1 : 2; /* first 3 active, last 2 disabled */
        u->created_at = 1000 + i;
        ASSERT_EQ(st->ops->add_user(st, u), 0);
    }

    ForgoAuthStoreUser out[10];
    ForgoAuthStoreListResult lr;

    /* Default query — all users */
    ForgoAuthStoreListQuery q = { .offset = 0, .limit = 10, .sort_col = NULL,
        .sort_dir = 0, .search = NULL, .status_filter = -1 };
    int n = st->ops->list_users_q(st, &q, out, 10, &lr);
    ASSERT_EQ(n, 5);
    ASSERT_EQ(lr.total, 5);

    st->ops->destroy(st);
}

TEST(store_list_users_q_offset_limit) {
    ForgoAuthStore *st = new_store();

    for (int i = 0; i < 10; i++) {
        ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
        char uid[32], uname[32];
        snprintf(uid, sizeof(uid), "usr_%d", i);
        snprintf(uname, sizeof(uname), "user%02d", i);
        snprintf(u->user_id, sizeof(u->user_id), "%s", uid);
        snprintf(u->username, sizeof(u->username), "%s", uname);
        u->status = 1;
        u->created_at = 1000 + i;
        ASSERT_EQ(st->ops->add_user(st, u), 0);
    }

    ForgoAuthStoreUser out[10];
    ForgoAuthStoreListResult lr;

    /* Page 1: offset=0, limit=3 */
    ForgoAuthStoreListQuery q = { .offset = 0, .limit = 3, .sort_col = "username",
        .sort_dir = 0, .search = NULL, .status_filter = -1 };
    int n = st->ops->list_users_q(st, &q, out, 10, &lr);
    ASSERT_EQ(n, 3);
    ASSERT_EQ(lr.total, 10);

    /* Page 2: offset=3, limit=3 */
    q.offset = 3;
    n = st->ops->list_users_q(st, &q, out, 10, &lr);
    ASSERT_EQ(n, 3);
    ASSERT_EQ(lr.total, 10);

    /* Beyond end: offset=9, limit=3 */
    q.offset = 9;
    n = st->ops->list_users_q(st, &q, out, 10, &lr);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(lr.total, 10);

    st->ops->destroy(st);
}

TEST(store_list_users_q_sort) {
    ForgoAuthStore *st = new_store();

    const char *names[] = {"charlie", "alice", "bob"};
    for (int i = 0; i < 3; i++) {
        ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
        char uid[32];
        snprintf(uid, sizeof(uid), "usr_%d", i);
        snprintf(u->user_id, sizeof(u->user_id), "%s", uid);
        snprintf(u->username, sizeof(u->username), "%s", names[i]);
        u->status = 1;
        u->created_at = 1000 + i;
        ASSERT_EQ(st->ops->add_user(st, u), 0);
    }

    ForgoAuthStoreUser out[10];
    ForgoAuthStoreListResult lr;

    /* Sort by username ASC */
    ForgoAuthStoreListQuery q = { .offset = 0, .limit = 10, .sort_col = "username",
        .sort_dir = FORGO_AUTH_STORE_SORT_ASC, .search = NULL, .status_filter = -1 };
    st->ops->list_users_q(st, &q, out, 10, &lr);
    ASSERT_STR_EQ(out[0].username, "alice");
    ASSERT_STR_EQ(out[1].username, "bob");
    ASSERT_STR_EQ(out[2].username, "charlie");

    /* Sort by username DESC */
    q.sort_dir = FORGO_AUTH_STORE_SORT_DESC;
    st->ops->list_users_q(st, &q, out, 10, &lr);
    ASSERT_STR_EQ(out[0].username, "charlie");
    ASSERT_STR_EQ(out[1].username, "bob");
    ASSERT_STR_EQ(out[2].username, "alice");

    st->ops->destroy(st);
}

TEST(store_list_users_q_search) {
    ForgoAuthStore *st = new_store();

    const char *names[] = {"alice", "bob", "alice_admin"};
    for (int i = 0; i < 3; i++) {
        ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
        char uid[32];
        snprintf(uid, sizeof(uid), "usr_%d", i);
        snprintf(u->user_id, sizeof(u->user_id), "%s", uid);
        snprintf(u->username, sizeof(u->username), "%s", names[i]);
        snprintf(u->display_name, sizeof(u->display_name), "Name %d", i);
        u->status = 1;
        u->created_at = 1000 + i;
        ASSERT_EQ(st->ops->add_user(st, u), 0);
    }

    ForgoAuthStoreUser out[10];
    ForgoAuthStoreListResult lr;

    /* Search for "alice" */
    ForgoAuthStoreListQuery q = { .offset = 0, .limit = 10, .sort_col = "username",
        .sort_dir = 0, .search = "alice", .status_filter = -1 };
    int n = st->ops->list_users_q(st, &q, out, 10, &lr);
    ASSERT_EQ(n, 2);
    ASSERT_EQ(lr.total, 2);

    /* Search for "bob" */
    q.search = "bob";
    n = st->ops->list_users_q(st, &q, out, 10, &lr);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(lr.total, 1);
    ASSERT_STR_EQ(out[0].username, "bob");

    /* Search for non-existent */
    q.search = "xyz";
    n = st->ops->list_users_q(st, &q, out, 10, &lr);
    ASSERT_EQ(n, 0);
    ASSERT_EQ(lr.total, 0);

    st->ops->destroy(st);
}

TEST(store_list_users_q_status_filter) {
    ForgoAuthStore *st = new_store();

    for (int i = 0; i < 5; i++) {
        ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
        char uid[32], uname[32];
        snprintf(uid, sizeof(uid), "usr_%d", i);
        snprintf(uname, sizeof(uname), "user%d", i);
        snprintf(u->user_id, sizeof(u->user_id), "%s", uid);
        snprintf(u->username, sizeof(u->username), "%s", uname);
        u->status = (i < 3) ? 1 : 2;
        u->created_at = 1000 + i;
        ASSERT_EQ(st->ops->add_user(st, u), 0);
    }

    ForgoAuthStoreUser out[10];
    ForgoAuthStoreListResult lr;

    /* Filter status=1 (active) */
    ForgoAuthStoreListQuery q = { .offset = 0, .limit = 10, .sort_col = NULL,
        .sort_dir = 0, .search = NULL, .status_filter = 1 };
    int n = st->ops->list_users_q(st, &q, out, 10, &lr);
    ASSERT_EQ(n, 3);
    ASSERT_EQ(lr.total, 3);

    /* Filter status=2 (disabled) */
    q.status_filter = 2;
    n = st->ops->list_users_q(st, &q, out, 10, &lr);
    ASSERT_EQ(n, 2);
    ASSERT_EQ(lr.total, 2);

    st->ops->destroy(st);
}

TEST(store_list_users_q_combined) {
    ForgoAuthStore *st = new_store();

    /* Insert diverse users */
    struct { const char *uid; const char *uname; int status; } data[] = {
        {"u1", "alice", 1}, {"u2", "alice_admin", 1}, {"u3", "bob", 1},
        {"u4", "alice_disabled", 2}, {"u5", "charlie", 2},
    };
    for (int i = 0; i < 5; i++) {
        ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
        snprintf(u->user_id, sizeof(u->user_id), "%s", data[i].uid);
        snprintf(u->username, sizeof(u->username), "%s", data[i].uname);
        u->status = data[i].status;
        u->created_at = 1000 + i;
        ASSERT_EQ(st->ops->add_user(st, u), 0);
    }

    ForgoAuthStoreUser out[10];
    ForgoAuthStoreListResult lr;

    /* Search "alice" + status=1: should match alice, alice_admin */
    ForgoAuthStoreListQuery q = { .offset = 0, .limit = 10, .sort_col = "username",
        .sort_dir = 0, .search = "alice", .status_filter = 1 };
    int n = st->ops->list_users_q(st, &q, out, 10, &lr);
    ASSERT_EQ(n, 2);
    ASSERT_EQ(lr.total, 2);
    ASSERT_STR_EQ(out[0].username, "alice");
    ASSERT_STR_EQ(out[1].username, "alice_admin");

    /* Same filter but paginated: offset=1, limit=1 */
    q.offset = 1;
    q.limit = 1;
    n = st->ops->list_users_q(st, &q, out, 10, &lr);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(lr.total, 2);
    ASSERT_STR_EQ(out[0].username, "alice_admin");

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  User Session Operations                                                  */
/* ========================================================================= */

TEST(store_user_session_insert_find) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUserSession sess_rec = {0}, *sess = &sess_rec;

    snprintf(sess->session_id, sizeof(sess->session_id), "sid_abc");
    snprintf(sess->user_id, sizeof(sess->user_id), "usr_123");
    snprintf(sess->auth_method, sizeof(sess->auth_method), "totp");
    snprintf(sess->ip, sizeof(sess->ip), "192.168.1.42");
    snprintf(sess->user_agent, sizeof(sess->user_agent), "Mozilla/5.0 Test");
    sess->created_at = time(NULL);
    sess->expires_at = time(NULL) + 86400;
    ASSERT_EQ(st->ops->add_user_session(st, sess), 0);

    const ForgoAuthStoreUserSession *found = st->ops->find_user_session(st, "sid_abc");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->user_id, "usr_123");
    ASSERT_STR_EQ(found->auth_method, "totp");
    ASSERT_STR_EQ(found->ip, "192.168.1.42");
    ASSERT_STR_EQ(found->user_agent, "Mozilla/5.0 Test");

    st->ops->destroy(st);
}

TEST(store_user_session_revoke) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUserSession sess_rec = {0}, *sess = &sess_rec;
    snprintf(sess->session_id, sizeof(sess->session_id), "sid_rev");
    snprintf(sess->user_id, sizeof(sess->user_id), "usr_123");
    sess->expires_at = time(NULL) + 86400;
    ASSERT_EQ(st->ops->add_user_session(st, sess), 0);

    ASSERT_EQ(st->ops->revoke_user_session(st, "sid_rev"), 0);
    ASSERT_NULL(st->ops->find_user_session(st, "sid_rev"));

    st->ops->destroy(st);
}

TEST(store_user_session_revoke_for_user) {
    ForgoAuthStore *st = new_store();

    for (int i = 0; i < 3; i++) {
        ForgoAuthStoreUserSession s_rec = {0}, *s = &s_rec;
        char sid[32];
        snprintf(sid, sizeof(sid), "sid_%d", i);
        snprintf(s->session_id, sizeof(s->session_id), "%s", sid);
        snprintf(s->user_id, sizeof(s->user_id), "usr_target");
        s->expires_at = time(NULL) + 86400;
        ASSERT_EQ(st->ops->add_user_session(st, s), 0);
    }

    int count = st->ops->revoke_user_sessions_for_user(st, "usr_target");
    ASSERT_EQ(count, 3);

    st->ops->destroy(st);
}

TEST(store_user_totp_last_step) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;

    snprintf(u->user_id, sizeof(u->user_id), "usr_totp");
    snprintf(u->username, sizeof(u->username), "totpuser");
    u->totp_last_step = 0;
    ASSERT_EQ(st->ops->add_user(st, u), 0);

    /* Initially zero */
    const ForgoAuthStoreUser *found = st->ops->find_user(st, "usr_totp");
    ASSERT_NOT_NULL(found);
    ASSERT_EQ(found->totp_last_step, 0);

    /* A login takes a step, once; an earlier one is refused too */
    ASSERT_EQ(st->ops->use_totp_step(st, "usr_totp", 12345), 0);
    ASSERT_EQ(st->ops->use_totp_step(st, "usr_totp", 12345), -1);
    ASSERT_EQ(st->ops->use_totp_step(st, "usr_totp", 12344), -1);
    found = st->ops->find_user(st, "usr_totp");
    ASSERT_NOT_NULL(found);
    ASSERT_EQ(found->totp_last_step, 12345);

    /* Large step values (uint64_t) */
    ASSERT_EQ(st->ops->use_totp_step(st, "usr_totp", 1800000000ULL), 0);
    found = st->ops->find_user(st, "usr_totp");
    ASSERT_NOT_NULL(found);
    ASSERT_EQ(found->totp_last_step, 1800000000ULL);

    st->ops->destroy(st);
}

TEST(store_user_session_list_method_filter) {
    ForgoAuthStore *st = new_store();

    /* Create sessions with different methods */
    for (int i = 0; i < 3; i++) {
        ForgoAuthStoreUserSession s_rec = {0}, *s = &s_rec;
        char sid[32];
        snprintf(sid, sizeof(sid), "sid_totp_%d", i);
        snprintf(s->session_id, sizeof(s->session_id), "%s", sid);
        snprintf(s->user_id, sizeof(s->user_id), "usr_a");
        snprintf(s->auth_method, sizeof(s->auth_method), "totp");
        s->expires_at = time(NULL) + 86400;
        ASSERT_EQ(st->ops->add_user_session(st, s), 0);
    }
    {
        ForgoAuthStoreUserSession s_rec = {0}, *s = &s_rec;
        snprintf(s->session_id, sizeof(s->session_id), "sid_recovery_0");
        snprintf(s->user_id, sizeof(s->user_id), "usr_a");
        snprintf(s->auth_method, sizeof(s->auth_method), "recovery");
        s->expires_at = time(NULL) + 86400;
        ASSERT_EQ(st->ops->add_user_session(st, s), 0);
    }

    /* Filter by method=totp */
    if (st->ops->list_user_sessions_q) {
        ForgoAuthStoreUserSession out[10];
        ForgoAuthStoreListResult lr = {0, 0};
        ForgoAuthStoreListQuery q = {
            .offset = 0, .limit = 10, .status_filter = -1,
            .method = "totp",
        };
        int n = st->ops->list_user_sessions_q(st, &q, out, 10, &lr);
        ASSERT_EQ(n, 3);
        ASSERT_EQ(lr.total, 3);

        /* Filter by method=recovery */
        q.method = "recovery";
        n = st->ops->list_user_sessions_q(st, &q, out, 10, &lr);
        ASSERT_EQ(n, 1);
        ASSERT_EQ(lr.total, 1);

        /* No filter shows all */
        q.method = NULL;
        n = st->ops->list_user_sessions_q(st, &q, out, 10, &lr);
        ASSERT_EQ(n, 4);
        ASSERT_EQ(lr.total, 4);
    }

    st->ops->destroy(st);
}

/* NIST 800-63B §7.1 — sessions bound to client attributes (IP, user-agent) */
TEST(store_user_session_ip_user_agent) {
    ForgoAuthStore *st = new_store();

    /* Session with IP and user-agent */
    ForgoAuthStoreUserSession s1_rec = {0}, *s1 = &s1_rec;
    snprintf(s1->session_id, sizeof(s1->session_id), "sid_ctx1");
    snprintf(s1->user_id, sizeof(s1->user_id), "usr_ctx");
    snprintf(s1->auth_method, sizeof(s1->auth_method), "totp");
    snprintf(s1->ip, sizeof(s1->ip), "2001:db8::1");
    snprintf(s1->user_agent, sizeof(s1->user_agent),
             "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)");
    s1->expires_at = time(NULL) + 86400;
    ASSERT_EQ(st->ops->add_user_session(st, s1), 0);

    const ForgoAuthStoreUserSession *found = st->ops->find_user_session(st, "sid_ctx1");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->ip, "2001:db8::1");
    ASSERT_STR_EQ(found->user_agent,
                  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)");

    /* Session with empty IP/UA (legacy or internal) */
    ForgoAuthStoreUserSession s2_rec = {0}, *s2 = &s2_rec;
    snprintf(s2->session_id, sizeof(s2->session_id), "sid_ctx2");
    snprintf(s2->user_id, sizeof(s2->user_id), "usr_ctx");
    snprintf(s2->auth_method, sizeof(s2->auth_method), "recovery");
    s2->expires_at = time(NULL) + 86400;
    ASSERT_EQ(st->ops->add_user_session(st, s2), 0);

    found = st->ops->find_user_session(st, "sid_ctx2");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->ip, "");
    ASSERT_STR_EQ(found->user_agent, "");

    /* List returns both with context preserved */
    ForgoAuthStoreUserSession out[4];
    int count = st->ops->list_user_sessions(st, "usr_ctx", out, 4);
    ASSERT_EQ(count, 2);

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Invite Operations                                                        */
/* ========================================================================= */

TEST(store_invite_insert_find) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreInvite inv_rec = {0}, *inv = &inv_rec;

    snprintf(inv->code, sizeof(inv->code), "abc123def456");
    snprintf(inv->created_by, sizeof(inv->created_by), "admin");
    inv->expires_at = time(NULL) + 604800;
    ASSERT_EQ(st->ops->add_invite(st, inv), 0);

    const ForgoAuthStoreInvite *found = st->ops->find_invite(st, "abc123def456");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->created_by, "admin");
    ASSERT_EQ(found->used, 0);

    st->ops->destroy(st);
}

TEST(store_invite_list) {
    ForgoAuthStore *st = new_store();

    ForgoAuthStoreInvite inv_rec = {0}, *inv = &inv_rec;
    snprintf(inv->code, sizeof(inv->code), "inv_1");
    snprintf(inv->created_by, sizeof(inv->created_by), "admin");
    inv->expires_at = time(NULL) + 604800;
    ASSERT_EQ(st->ops->add_invite(st, inv), 0);

    ForgoAuthStoreInvite out[10];
    int count = st->ops->list_invites(st, out, 10);
    ASSERT_EQ(count, 1);
    ASSERT_STR_EQ(out[0].code, "inv_1");

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Username Governance                                                      */
/* ========================================================================= */

TEST(store_reserved_username_add_find) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreReservedUsername r;
    memset(&r, 0, sizeof(r));
    snprintf(r.username, sizeof(r.username), "admin");
    snprintf(r.reason, sizeof(r.reason), "system");
    r.created_at = time(NULL);

    ASSERT_EQ(st->ops->add_reserved_username(st, &r), 0);
    ASSERT_NOT_NULL(st->ops->find_reserved_username(st, "admin"));
    ASSERT_NULL(st->ops->find_reserved_username(st, "other"));

    /* Duplicate should fail */
    ASSERT_EQ(st->ops->add_reserved_username(st, &r), -1);

    st->ops->destroy(st);
}

TEST(store_reserved_username_remove) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreReservedUsername r;
    memset(&r, 0, sizeof(r));
    snprintf(r.username, sizeof(r.username), "reserved1");
    r.created_at = time(NULL);
    st->ops->add_reserved_username(st, &r);

    ASSERT_EQ(st->ops->remove_reserved_username(st, "reserved1"), 0);
    ASSERT_NULL(st->ops->find_reserved_username(st, "reserved1"));

    st->ops->destroy(st);
}

TEST(store_blocked_username_add_find) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreBlockedUsername b;
    memset(&b, 0, sizeof(b));
    snprintf(b.username, sizeof(b.username), "badword");
    snprintf(b.reason, sizeof(b.reason), "inappropriate");
    b.created_at = time(NULL);

    ASSERT_EQ(st->ops->add_blocked_username(st, &b), 0);
    ASSERT_NOT_NULL(st->ops->find_blocked_username(st, "badword"));
    ASSERT_NULL(st->ops->find_blocked_username(st, "goodword"));

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Audit Event Operations                                                   */
/* ========================================================================= */

TEST(store_audit_insert_list) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreAuditEvent e_rec = {0}, *e = &e_rec;
    snprintf(e->event, sizeof(e->event), "user.login.success");
    snprintf(e->actor_id, sizeof(e->actor_id), "usr_abc");
    snprintf(e->actor_type, sizeof(e->actor_type), "user");
    snprintf(e->ip, sizeof(e->ip), "127.0.0.1");
    e->severity = 0;
    ASSERT_EQ(st->ops->add_audit_event(st, e), 0);

    ForgoAuthStoreAuditEvent out[10];
    int count = st->ops->list_audit_events(st, NULL, out, 10);
    ASSERT_EQ(count, 1);
    ASSERT_STR_EQ(out[0].event, "user.login.success");
    ASSERT_STR_EQ(out[0].actor_id, "usr_abc");
    ASSERT_STR_EQ(out[0].ip, "127.0.0.1");

    st->ops->destroy(st);
}

TEST(store_audit_newest_first) {
    ForgoAuthStore *st = new_store();

    ForgoAuthStoreAuditEvent e1_rec = {0}, *e1 = &e1_rec;
    snprintf(e1->event, sizeof(e1->event), "first");
    ASSERT_EQ(st->ops->add_audit_event(st, e1), 0);
    ForgoAuthStoreAuditEvent e2_rec = {0}, *e2 = &e2_rec;
    snprintf(e2->event, sizeof(e2->event), "second");
    ASSERT_EQ(st->ops->add_audit_event(st, e2), 0);
    ForgoAuthStoreAuditEvent e3_rec = {0}, *e3 = &e3_rec;
    snprintf(e3->event, sizeof(e3->event), "third");
    ASSERT_EQ(st->ops->add_audit_event(st, e3), 0);

    ForgoAuthStoreAuditEvent out[10];
    int count = st->ops->list_audit_events(st, NULL, out, 10);
    ASSERT_EQ(count, 3);
    ASSERT_STR_EQ(out[0].event, "third");
    ASSERT_STR_EQ(out[1].event, "second");
    ASSERT_STR_EQ(out[2].event, "first");

    st->ops->destroy(st);
}

TEST(store_audit_prefix_filter) {
    ForgoAuthStore *st = new_store();

    ForgoAuthStoreAuditEvent e1_rec = {0}, *e1 = &e1_rec;
    snprintf(e1->event, sizeof(e1->event), "user.login.success");
    ASSERT_EQ(st->ops->add_audit_event(st, e1), 0);
    ForgoAuthStoreAuditEvent e2_rec = {0}, *e2 = &e2_rec;
    snprintf(e2->event, sizeof(e2->event), "user.login.failed");
    ASSERT_EQ(st->ops->add_audit_event(st, e2), 0);
    ForgoAuthStoreAuditEvent e3_rec = {0}, *e3 = &e3_rec;
    snprintf(e3->event, sizeof(e3->event), "oauth.token.granted");
    ASSERT_EQ(st->ops->add_audit_event(st, e3), 0);

    ForgoAuthStoreAuditFilter f = { .event_prefix = "user.login", .since = 0, .severity = -1 };
    ForgoAuthStoreAuditEvent out[10];
    int count = st->ops->list_audit_events(st, &f, out, 10);
    ASSERT_EQ(count, 2);

    st->ops->destroy(st);
}

TEST(store_audit_time_filter) {
    ForgoAuthStore *st = new_store();

    ForgoAuthStoreAuditEvent e1_rec = {0}, *e1 = &e1_rec;
    snprintf(e1->event, sizeof(e1->event), "old.event");
    e1->timestamp = time(NULL) - 7200; /* 2 hours ago */
    ASSERT_EQ(st->ops->add_audit_event(st, e1), 0);

    ForgoAuthStoreAuditEvent e2_rec = {0}, *e2 = &e2_rec;
    snprintf(e2->event, sizeof(e2->event), "new.event");
    /* e2->timestamp is set to now by insert */
    ASSERT_EQ(st->ops->add_audit_event(st, e2), 0);

    ForgoAuthStoreAuditFilter f = { .event_prefix = NULL, .since = time(NULL) - 3600, .severity = -1 };
    ForgoAuthStoreAuditEvent out[10];
    int count = st->ops->list_audit_events(st, &f, out, 10);
    ASSERT_EQ(count, 1);
    ASSERT_STR_EQ(out[0].event, "new.event");

    st->ops->destroy(st);
}

TEST(store_audit_severity_filter) {
    ForgoAuthStore *st = new_store();

    ForgoAuthStoreAuditEvent e1_rec = {0}, *e1 = &e1_rec;
    snprintf(e1->event, sizeof(e1->event), "info.event");
    e1->severity = 0;
    ASSERT_EQ(st->ops->add_audit_event(st, e1), 0);

    ForgoAuthStoreAuditEvent e2_rec = {0}, *e2 = &e2_rec;
    snprintf(e2->event, sizeof(e2->event), "warn.event");
    e2->severity = 1;
    ASSERT_EQ(st->ops->add_audit_event(st, e2), 0);

    ForgoAuthStoreAuditEvent e3_rec = {0}, *e3 = &e3_rec;
    snprintf(e3->event, sizeof(e3->event), "crit.event");
    e3->severity = 2;
    ASSERT_EQ(st->ops->add_audit_event(st, e3), 0);

    ForgoAuthStoreAuditFilter f = { .event_prefix = NULL, .since = 0, .severity = 2 };
    ForgoAuthStoreAuditEvent out[10];
    int count = st->ops->list_audit_events(st, &f, out, 10);
    ASSERT_EQ(count, 1);
    ASSERT_STR_EQ(out[0].event, "crit.event");

    st->ops->destroy(st);
}

TEST(store_audit_count) {
    ForgoAuthStore *st = new_store();

    for (int i = 0; i < 5; i++) {
        ForgoAuthStoreAuditEvent e_rec = {0}, *e = &e_rec;
        snprintf(e->event, sizeof(e->event), "user.login.success");
        ASSERT_EQ(st->ops->add_audit_event(st, e), 0);
    }
    for (int i = 0; i < 3; i++) {
        ForgoAuthStoreAuditEvent e_rec = {0}, *e = &e_rec;
        snprintf(e->event, sizeof(e->event), "oauth.token.granted");
        ASSERT_EQ(st->ops->add_audit_event(st, e), 0);
    }

    ASSERT_EQ(st->ops->count_audit_events(st, "user.login", 0), 5);
    ASSERT_EQ(st->ops->count_audit_events(st, "oauth.token", 0), 3);
    ASSERT_EQ(st->ops->count_audit_events(st, NULL, 0), 8);
    ASSERT_EQ(st->ops->count_audit_events(st, "", 0), 8);

    st->ops->destroy(st);
}

TEST(store_audit_list_limit) {
    ForgoAuthStore *st = new_store();

    for (int i = 0; i < 10; i++) {
        ForgoAuthStoreAuditEvent e_rec = {0}, *e = &e_rec;
        snprintf(e->event, sizeof(e->event), "event.%d", i);
        ASSERT_EQ(st->ops->add_audit_event(st, e), 0);
    }

    ForgoAuthStoreAuditEvent out[3];
    int count = st->ops->list_audit_events(st, NULL, out, 3);
    ASSERT_EQ(count, 3);
    /* Should get newest 3 */
    ASSERT_STR_EQ(out[0].event, "event.9");

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Domain Operations                                                        */
/* ========================================================================= */

TEST(store_domain_insert_find) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreDomain a_rec = {0}, *a = &a_rec;
    snprintf(a->domain_id, sizeof(a->domain_id), "shop");
    snprintf(a->display_name, sizeof(a->display_name), "Shop");
    snprintf(a->audience_url, sizeof(a->audience_url), "https://shop.example.com");
    a->num_scopes = a->num_roles = a->num_links = 1;
    a->members_only = 1;
    snprintf(a->scopes[0].name, sizeof(a->scopes[0].name), "read");
    snprintf(a->scopes[0].description, sizeof(a->scopes[0].description), "\"R\" \\ \001 \xc3\xa9\n");
    snprintf(a->roles[0].name, sizeof(a->roles[0].name), "viewer");
    snprintf(a->roles[0].scopes, sizeof(a->roles[0].scopes), "read write");
    snprintf(a->links[0].url, sizeof(a->links[0].url), "https://x");
    a->created_at = time(NULL);
    ASSERT_EQ(st->ops->put_domain(st, a), 0);

    const ForgoAuthStoreDomain *found = st->ops->find_domain(st, "shop");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->domain_id, "shop");
    ASSERT_STR_EQ(found->display_name, "Shop");
    ASSERT_EQ(found->num_scopes, 1);
    ASSERT_STR_EQ(found->scopes[0].description, a->scopes[0].description);
    ASSERT_STR_EQ(found->roles[0].scopes, "read write");
    ASSERT_STR_EQ(found->links[0].url, "https://x");
    ASSERT_EQ(found->members_only, 1);
    ASSERT_EQ(found->version, 1);

    st->ops->destroy(st);
}

TEST(store_domain_list) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreDomain a1_rec = {0}, *a1 = &a1_rec;
    snprintf(a1->domain_id, sizeof(a1->domain_id), "domain-a");
    ASSERT_EQ(st->ops->put_domain(st, a1), 0);
    ForgoAuthStoreDomain a2_rec = {0}, *a2 = &a2_rec;
    snprintf(a2->domain_id, sizeof(a2->domain_id), "domain-b");
    ASSERT_EQ(st->ops->put_domain(st, a2), 0);

    ForgoAuthStoreDomain out[10];
    int count = st->ops->list_domains(st, out, 10);
    ASSERT_EQ(count, 2);

    st->ops->destroy(st);
}

TEST(store_domain_remove) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreDomain a_rec = {0}, *a = &a_rec;
    snprintf(a->domain_id, sizeof(a->domain_id), "del-me");
    ASSERT_EQ(st->ops->put_domain(st, a), 0);

    ASSERT_EQ(st->ops->remove_domain(st, "del-me", NULL), 0);
    ASSERT_NULL(st->ops->find_domain(st, "del-me"));
    ASSERT_EQ(st->ops->remove_domain(st, "del-me", NULL), -1);

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  User Role Operations                                                     */
/* ========================================================================= */

TEST(store_user_role_add_list) {
    ForgoAuthStore *st = new_store();
    ASSERT_EQ(st->ops->add_user_role(st, "usr_1", "shop", "host"), 0);
    ASSERT_EQ(st->ops->add_user_role(st, "usr_1", "shop", "admin"), 0);
    ASSERT_EQ(st->ops->add_user_role(st, "usr_2", "shop", "user"), 0);

    ForgoAuthStoreUserRole out[10];
    int count = st->ops->list_user_roles(st, "usr_1", NULL, out, 10);
    ASSERT_EQ(count, 2);

    count = st->ops->list_user_roles(st, "usr_2", NULL, out, 10);
    ASSERT_EQ(count, 1);
    ASSERT_STR_EQ(out[0].role_name, "user");

    st->ops->destroy(st);
}

TEST(store_user_role_duplicate) {
    ForgoAuthStore *st = new_store();
    ASSERT_EQ(st->ops->add_user_role(st, "usr_1", "shop", "host"), 0);
    ASSERT_EQ(st->ops->add_user_role(st, "usr_1", "shop", "host"), 1);
    st->ops->destroy(st);
}

TEST(store_user_role_remove) {
    ForgoAuthStore *st = new_store();
    st->ops->add_user_role(st, "usr_1", "shop", "host");
    st->ops->add_user_role(st, "usr_1", "shop", "admin");

    ASSERT_EQ(st->ops->remove_user_role(st, "usr_1", "shop", "host"), 0);

    ForgoAuthStoreUserRole out[10];
    int count = st->ops->list_user_roles(st, "usr_1", NULL, out, 10);
    ASSERT_EQ(count, 1);
    ASSERT_STR_EQ(out[0].role_name, "admin");

    ASSERT_EQ(st->ops->remove_user_role(st, "usr_1", "shop", "host"), -1);

    st->ops->destroy(st);
}

TEST(store_roles_go_with_the_domain_version_that_drops_them) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreDomain *d = calloc(1, sizeof(*d));
    snprintf(d->domain_id, sizeof(d->domain_id), "shop");
    snprintf(d->display_name, sizeof(d->display_name), "Shop");
    d->num_roles = 2;
    snprintf(d->roles[0].name, sizeof(d->roles[0].name), "editor");
    snprintf(d->roles[1].name, sizeof(d->roles[1].name), "viewer");
    ASSERT_EQ(st->ops->put_domain(st, d), 0);
    ASSERT_EQ(st->ops->add_user_role(st, "usr_1", "shop", "editor"), 0);
    ASSERT_EQ(st->ops->add_user_role(st, "usr_1", "shop", "viewer"), 0);
    ASSERT_EQ(st->ops->add_user_role(st, "usr_2", "shop", "editor"), 0);
    ASSERT_EQ(st->ops->add_user_role(st, "usr_2", "other", "editor"), 0);

    /* A version that isn't saved takes nothing */
    ForgoAuthStoreUserRole out[10];
    d->num_roles = 0;
    d->version = 7;
    ASSERT_EQ(st->ops->put_domain(st, d), 1);
    ASSERT_EQ(st->ops->list_user_roles(st, NULL, "shop", out, 10), 3);

    /* The file drops "editor", and later has it again: nobody has it then */
    d->version = 1;
    d->num_roles = 1;
    ForgoAuthStoreRole editor = d->roles[0];
    d->roles[0] = d->roles[1];
    ASSERT_EQ(st->ops->put_domain(st, d), 0);
    d->version = 2;
    d->roles[d->num_roles++] = editor;
    ASSERT_EQ(st->ops->put_domain(st, d), 0);
    ASSERT_EQ(st->ops->list_user_roles(st, NULL, "shop", out, 10), 1);
    ASSERT_STR_EQ(out[0].role_name, "viewer");
    ASSERT_EQ(st->ops->list_user_roles(st, NULL, "other", out, 10), 1);

    /* None left */
    d->version = 3;
    d->num_roles = 0;
    ASSERT_EQ(st->ops->put_domain(st, d), 0);
    ASSERT_EQ(st->ops->list_user_roles(st, NULL, "shop", out, 10), 0);
    free(d);
    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Every write is saved, and what is used once is used once                 */
/* ========================================================================= */

/* Lookups between reading a record and writing it, as handlers make. They
   used to end the write-back of changes to it. */
static void other_calls(ForgoAuthStore *st) {
    st->ops->find_client(st, "nobody");
    st->ops->find_user(st, "usr_nobody");
    st->ops->find_invite(st, "none");
    st->ops->find_session(st, "none");
    ForgoAuthStoreAuditEvent e = {0};
    snprintf(e.event, sizeof(e.event), "test");
    st->ops->add_audit_event(st, &e);
}

static void add_test_user(ForgoAuthStore *st, const char *id, const char *name) {
    ForgoAuthStoreUser u = {0};
    snprintf(u.user_id, sizeof(u.user_id), "%s", id);
    snprintf(u.username, sizeof(u.username), "%s", name);
    u.status = FORGO_AUTH_STORE_USER_ACTIVE;
    ASSERT_EQ(st->ops->add_user(st, &u), 0);
}

static ForgoAuthStoreSession next_session(const char *family,
                                          const char *token) {
    ForgoAuthStoreSession s = {0};
    snprintf(s.session_id, sizeof(s.session_id), "%s", family);
    snprintf(s.refresh_token, sizeof(s.refresh_token), "%s", token);
    snprintf(s.user_id, sizeof(s.user_id), "usr_1");
    s.expires_at = time(NULL) + 60;
    return s;
}

TEST(store_session_is_consumed_once) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreSession s = {0};
    snprintf(s.session_id, sizeof(s.session_id), "s1");
    snprintf(s.refresh_token, sizeof(s.refresh_token), "rt-1");
    snprintf(s.user_id, sizeof(s.user_id), "usr_1");
    s.expires_at = time(NULL) + 60;
    ASSERT_EQ(st->ops->add_session(st, &s), 0);
    ASSERT_EQ(st->ops->add_session(st, &s), -1); /* the same token */
    other_calls(st);
    ForgoAuthStoreSession next = next_session("s1", "rt-2");
    ASSERT_EQ(st->ops->consume_session(st, "rt-none", &next), 1);
    ASSERT(!st->ops->find_session(st, "rt-2"));
    /* The next one can't be saved: this one isn't used up */
    ASSERT_EQ(st->ops->consume_session(st, "rt-1", &s), -1);
    ASSERT(!st->ops->find_session(st, "rt-1")->revoked);
    ASSERT_EQ(st->ops->consume_session(st, "rt-1", &next), 0);
    ForgoAuthStoreSession more = next_session("s1", "rt-3");
    ASSERT_EQ(st->ops->consume_session(st, "rt-1", &more), 1);
    ASSERT(!st->ops->find_session(st, "rt-3"));
    other_calls(st);
    const ForgoAuthStoreSession *found = st->ops->find_session(st, "rt-1");
    ASSERT(found && found->revoked);
    ASSERT(!st->ops->find_session(st, "rt-2")->revoked);
    ASSERT_EQ(st->ops->revoke_session_family(st, "s1"), 1);
    ASSERT(st->ops->find_session(st, "rt-2")->revoked);
    st->ops->destroy(st);
}

TEST(store_invite_adds_one_user_or_stays) {
    ForgoAuthStore *st = new_store();
    time_t now = time(NULL);
    ForgoAuthStoreInvite inv = {0};
    ForgoAuthStoreReservedUsername name = {0};
    snprintf(inv.code, sizeof(inv.code), "inv-1");
    snprintf(inv.reserved_username, sizeof(inv.reserved_username), "bob");
    snprintf(name.username, sizeof(name.username), "bob");
    inv.expires_at = now + 60;
    ASSERT_EQ(st->ops->add_invite(st, &inv), 0);
    ASSERT_STR_EQ(st->ops->find_reserved_username(st, "bob")->invite_code, "inv-1");
    ASSERT_EQ(st->ops->add_reserved_username(st, &name), -1);
    add_test_user(st, "usr_1", "one");

    /* The name is taken: the invite is still good */
    ForgoAuthStoreUser u = {0};
    snprintf(u.user_id, sizeof(u.user_id), "usr_2");
    snprintf(u.username, sizeof(u.username), "one");
    ASSERT_EQ(st->ops->redeem_invite(st, "inv-1", now, &u), -1);
    ASSERT_EQ(st->failed, 0);
    ASSERT_EQ(st->ops->find_invite(st, "inv-1")->used, 0);
    ASSERT_NULL(st->ops->find_user(st, "usr_2"));

    /* It is too late */
    snprintf(u.username, sizeof(u.username), "bob");
    ASSERT_EQ(st->ops->redeem_invite(st, "inv-1", now + 61, &u), 1);
    ASSERT_NULL(st->ops->find_user(st, "usr_2"));

    ASSERT_EQ(st->ops->redeem_invite(st, "inv-1", now, &u), 0);
    ASSERT_NOT_NULL(st->ops->find_user(st, "usr_2"));
    ASSERT_NULL(st->ops->find_reserved_username(st, "bob"));
    snprintf(u.user_id, sizeof(u.user_id), "usr_3");
    snprintf(u.username, sizeof(u.username), "eve");
    ASSERT_EQ(st->ops->redeem_invite(st, "inv-1", now, &u), 1);
    ASSERT_NULL(st->ops->find_user(st, "usr_3"));
    other_calls(st);
    ASSERT_EQ(st->ops->find_invite(st, "inv-1")->used, 1);

    /* Another, whose name is freed: then it is for any */
    snprintf(inv.code, sizeof(inv.code), "inv-2");
    ASSERT_EQ(st->ops->add_invite(st, &inv), 0);
    ASSERT_EQ(st->ops->remove_reserved_username(st, "bob"), 0);
    ASSERT_EQ(st->ops->remove_reserved_username(st, "bob"), -1);
    ASSERT_STR_EQ(st->ops->find_invite(st, "inv-2")->reserved_username, "");
    ASSERT_STR_EQ(st->ops->find_invite(st, "inv-1")->reserved_username, "bob");
    st->ops->destroy(st);
}

TEST(store_one_name_one_invite) {
    ForgoAuthStore *st = new_store();
    time_t now = time(NULL);
    ForgoAuthStoreInvite a = {.code = "a", .reserved_username = "bob", .expires_at = now + 60};
    ForgoAuthStoreInvite b = a, c = a, any = {.code = "any", .expires_at = now + 60};
    snprintf(b.code, sizeof(b.code), "b");
    snprintf(c.code, sizeof(c.code), "c");
    ASSERT_EQ(st->ops->add_invite(st, &any), 0);
    ASSERT_EQ(st->ops->add_invite(st, &a), 0);
    ASSERT_EQ(st->ops->add_invite(st, &b), 1);
    ASSERT_NULL(st->ops->find_invite(st, "b"));
    ASSERT_STR_EQ(st->ops->find_reserved_username(st, "bob")->invite_code, "a");
    ASSERT_EQ(st->ops->remove_invite(st, "a"), 0);
    ASSERT_EQ(st->ops->add_invite(st, &c), 0);
    st->ops->destroy(st);
}

TEST(store_recovery_code_ends_all_logins_once) {
    ForgoAuthStore *st = new_store();
    add_test_user(st, "usr_1", "one");
    ASSERT_EQ(st->ops->set_user_status(st, "usr_1", -1, FORGO_AUTH_STORE_USER_ACTIVE), 0);
    ForgoAuthStoreUserSession us = {.session_id = "s1", .user_id = "usr_1", .expires_at = time(NULL) + 60};
    ForgoAuthStoreSession rt = next_session("f1", "rt-1");
    snprintf(rt.user_id, sizeof(rt.user_id), "usr_1");
    ASSERT_EQ(st->ops->add_user_session(st, &us), 0);
    ASSERT_EQ(st->ops->add_session(st, &rt), 0);
    ASSERT_EQ(st->ops->use_recovery_code(st, "usr_1", 3, FORGO_AUTH_STORE_USER_SETUP_REQUIRED), 0);
    ASSERT_NULL(st->ops->find_user_session(st, "s1"));
    ASSERT(st->ops->find_session(st, "rt-1")->revoked);
    /* The same code again, a moment later: what the first one gave stays */
    snprintf(us.session_id, sizeof(us.session_id), "s2");
    ASSERT_EQ(st->ops->add_user_session(st, &us), 0);
    ASSERT_EQ(st->ops->use_recovery_code(st, "usr_1", 3, FORGO_AUTH_STORE_USER_SETUP_REQUIRED), -1);
    ASSERT_NOT_NULL(st->ops->find_user_session(st, "s2"));
    ASSERT_EQ(st->ops->find_user(st, "usr_1")->status, FORGO_AUTH_STORE_USER_SETUP_REQUIRED);
    ASSERT_EQ(st->ops->find_user(st, "usr_1")->recovery_used_mask, 8);
    st->ops->destroy(st);
}

TEST(store_reservation_goes_with_the_invite_that_brought_it) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreReservedUsername name = {.username = "root", .reason = "ours"};
    ForgoAuthStoreInvite inv = {.code = "inv-1", .reserved_username = "root",
                                .expires_at = time(NULL) + 60};
    ASSERT_EQ(st->ops->add_reserved_username(st, &name), 0);
    ASSERT_EQ(st->ops->add_invite(st, &inv), 0);
    ASSERT_STR_EQ(st->ops->find_reserved_username(st, "root")->reason, "ours");
    ASSERT_STR_EQ(st->ops->find_reserved_username(st, "root")->invite_code, "inv-1");
    ASSERT_EQ(st->ops->remove_invite(st, "inv-1"), 0);
    ASSERT_EQ(st->ops->remove_invite(st, "inv-1"), -1);
    ASSERT_STR_EQ(st->ops->find_reserved_username(st, "root")->invite_code, "");
    ASSERT_EQ(st->ops->remove_reserved_username(st, "root"), 0);
    ASSERT_EQ(st->ops->add_invite(st, &inv), 0);
    ASSERT_EQ(st->ops->remove_invite(st, "inv-1"), 0);
    ASSERT_NULL(st->ops->find_reserved_username(st, "root"));
    st->ops->destroy(st);
}

/* What a filter lets through is the same in every store */
TEST(store_lists_take_filters_as_they_are) {
    ForgoAuthStore *st = new_store();
    const ForgoAuthStoreOps *ops = st->ops;
    static const char *const NAMES[] = {"a_b", "axb", "a%b", "Zoe\\"};
    ForgoAuthStoreUser *out = calloc(8, sizeof(*out));
    ForgoAuthStoreListResult r;
    for (int i = 0; i < 4; i++) {
        ForgoAuthStoreUser u = {.status = i, .created_at = 1000};
        snprintf(u.user_id, sizeof(u.user_id), "usr_%d", i);
        snprintf(u.username, sizeof(u.username), "u%d", i);
        snprintf(u.display_name, sizeof(u.display_name), "%s", NAMES[i]);
        ASSERT_EQ(ops->add_user(st, &u), 0);
    }
    static const struct { const char *search, *status; int found; } CASES[] = {
        {"a_b", NULL, 1}, {"%", NULL, 1}, {"\\", NULL, 1}, {"zOE", NULL, 1}, {"b", "", 3},
        {NULL, "1,", 1}, {NULL, ",", 4}, {NULL, "0,,2", 2}, {NULL, "x", 0},
        {NULL, "1x", 0}, {NULL, "99999999999", 0}, {NULL, "3) OR (1=1", 0}, {"a", "0,1", 2}, {"'", NULL, 0}};
    for (size_t i = 0; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        ForgoAuthStoreListQuery q = {.search = CASES[i].search, .status_csv = CASES[i].status,
                                     .status_filter = -1, .limit = 8};
        ASSERT_EQ(ops->list_users_q(st, &q, out, 8, &r), CASES[i].found);
        ASSERT_EQ(r.total, CASES[i].found);
        ASSERT_EQ(st->failed, 0);
    }
    /* All were made in the same second: pages neither repeat nor miss one */
    int seen = 0;
    for (int i = 0; i < 4; i++) {
        ForgoAuthStoreListQuery q = {.status_filter = -1, .limit = 1, .offset = i};
        ASSERT_EQ(ops->list_users_q(st, &q, out, 8, &r), 1);
        ASSERT_EQ(r.total, 4);
        seen |= 1 << (out[0].user_id[4] - '0');
    }
    ASSERT_EQ(seen, 15);
    free(out);

    ForgoAuthStoreUserSession s = {.expires_at = time(NULL) + 60}, found[4];
    static const char *const METHODS[] = {"totp", "email_otp", "invite"};
    for (int i = 0; i < 3; i++) {
        snprintf(s.session_id, sizeof(s.session_id), "s%d", i);
        snprintf(s.auth_method, sizeof(s.auth_method), "%s", METHODS[i]);
        ASSERT_EQ(ops->add_user_session(st, &s), 0);
    }
    ForgoAuthStoreListQuery q = {.status_filter = -1, .method = "totp,email_otp"};
    ASSERT_EQ(ops->list_user_sessions_q(st, &q, found, 4, &r), 2);
    q.method = "tot";
    ASSERT_EQ(ops->list_user_sessions_q(st, &q, found, 4, &r), 0);

    ForgoAuthStoreAuditEvent e = {.timestamp = 5}, events[4];
    static const char *const EVENTS[] = {"user.login", "user_login", "admin.x"};
    for (int i = 0; i < 3; i++) {
        snprintf(e.event, sizeof(e.event), "%s", EVENTS[i]);
        ASSERT_EQ(ops->add_audit_event(st, &e), 0);
    }
    ForgoAuthStoreAuditFilter f = {.event_prefix = "user_", .severity = -1};
    ASSERT_EQ(ops->list_audit_events(st, &f, events, 4), 1);
    ASSERT_STR_EQ(events[0].event, "user_login");
    ASSERT_EQ(ops->count_audit_events(st, "user_,admin.", 0), 2);
    ASSERT_EQ(ops->count_audit_events(st, "%", 0), 0);
    /* The newest first, also among those of one second */
    for (int i = 0; i < 1100; i++) {
        snprintf(e.event, sizeof(e.event), "e%d", i);
        ASSERT_EQ(ops->add_audit_event(st, &e), 0);
    }
    ForgoAuthStoreListQuery newest = {.limit = 4, .sort_dir = FORGO_AUTH_STORE_SORT_DESC};
    ForgoAuthStoreAuditFilter everything = {.severity = -1};
    ASSERT_EQ(ops->list_audit_events_q(st, &newest, &everything, events, 4, &r), 4);
    ASSERT_STR_EQ(events[0].event, "e1099");
    ASSERT_STR_EQ(events[3].event, "e1096");
    st->ops->destroy(st);
}

TEST(store_domain_with_the_longest_names_can_be_read) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreDomain *d = calloc(1, sizeof(*d));
    char json[2048], name[FORGO_AUTH_STORE_MAX_SCOPE_NAME + 1], role[FORGO_AUTH_STORE_MAX_ROLE], why[256];
    memset(name, 'n', sizeof(name));
    memset(role, 'r', sizeof(role));
    name[sizeof(name) - 1] = role[sizeof(role) - 1] = '\0';
    snprintf(d->domain_id, sizeof(d->domain_id), "long");
    snprintf(json, sizeof(json), "{\"scopes\":{\"%s\":\"\"}}", name);
    ASSERT_EQ(forgo_auth_store_read_rules(d, json, why, sizeof(why)), -1);
    name[sizeof(name) - 2] = '\0';
    snprintf(json, sizeof(json), "{\"scopes\":{\"%s\":\"\"},\"roles\":{\"%s\":{\"scopes\":[\"%s\"]}}}",
             name, role, name);
    ASSERT_EQ(forgo_auth_store_read_rules(d, json, why, sizeof(why)), 0);
    ASSERT_EQ(st->ops->put_domain(st, d), 0);
    const ForgoAuthStoreDomain *found = st->ops->find_domain(st, "long");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->scopes[0].name, name);
    ASSERT_STR_EQ(found->roles[0].scopes, name);
    ASSERT_STR_EQ(found->roles[0].name, role);
    free(d);
    st->ops->destroy(st);
}

TEST(store_auth_code_keeps_its_user_and_is_consumed_once) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreAuthCode a = {0};
    snprintf(a.code, sizeof(a.code), "code-1");
    snprintf(a.client_id, sizeof(a.client_id), "app");
    snprintf(a.user_id, sizeof(a.user_id), "usr_1");
    snprintf(a.nonce, sizeof(a.nonce), "n-1");
    a.expires_at = time(NULL) + 60;
    ASSERT_EQ(st->ops->add_auth_code(st, &a), 0);
    other_calls(st);
    ASSERT_STR_EQ(st->ops->find_auth_code(st, "code-1")->user_id, "usr_1");
    ASSERT_STR_EQ(st->ops->find_auth_code(st, "code-1")->nonce, "n-1");
    ForgoAuthStoreSession next = next_session("s1", "rt-1");
    ForgoAuthStoreSession more = next_session("s1", "rt-2");
    ASSERT_EQ(st->ops->consume_auth_code(st, "code-1", &next), 0);
    ASSERT_EQ(st->ops->consume_auth_code(st, "code-1", &more), 1);
    ASSERT(st->ops->find_session(st, "rt-1"));
    ASSERT(!st->ops->find_session(st, "rt-2"));
    st->ops->destroy(st);
}

TEST(store_device_code_is_consumed_once_and_only_when_approved) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreDeviceCode d = {0};
    snprintf(d.device_code, sizeof(d.device_code), "dev-1");
    snprintf(d.user_code, sizeof(d.user_code), "AAAA-BBBB");
    snprintf(d.client_id, sizeof(d.client_id), "cli");
    d.expires_at = time(NULL) + 60;
    ASSERT_EQ(st->ops->add_device_code(st, &d), 0);
    ASSERT_EQ(st->ops->set_device_poll(st, "dev-1", 1234567890), 0);
    other_calls(st);
    ASSERT_EQ(st->ops->find_device_code(st, "dev-1")->last_poll, 1234567890);
    ForgoAuthStoreSession next = next_session("s1", "rt-1");
    ForgoAuthStoreSession more = next_session("s1", "rt-2");
    ASSERT_EQ(st->ops->consume_device_code(st, "dev-1", &next), 1);
    ASSERT(!st->ops->find_session(st, "rt-1"));
    ASSERT_EQ(st->ops->approve_device_code(st, "AAAA-BBBB", "usr_1", "read"), 0);
    ASSERT_EQ(st->ops->approve_device_code(st, "AAAA-BBBB", "usr_2", "read"), -1);
    ASSERT_EQ(st->ops->deny_device_code(st, "AAAA-BBBB"), -1);
    other_calls(st);
    ASSERT_STR_EQ(st->ops->find_device_code(st, "dev-1")->user_id, "usr_1");
    ASSERT_STR_EQ(st->ops->find_device_code(st, "dev-1")->scope, "read");
    ASSERT_EQ(st->ops->consume_device_code(st, "dev-1", &next), 0);
    ASSERT_EQ(st->ops->consume_device_code(st, "dev-1", &more), 1);
    ASSERT(st->ops->find_session(st, "rt-1"));
    ASSERT(!st->ops->find_session(st, "rt-2"));
    st->ops->destroy(st);
}

TEST(store_email_code_is_used_once) {
    ForgoAuthStore *st = new_store();
    const ForgoAuthStoreOps *ops = st->ops;
    time_t now = time(NULL);
    ForgoAuthStoreEmailCode c = {.user_id = "u1", .purpose = "login",
                                 .nonce = "n1", .expires_at = now + 900};
    ASSERT_EQ(ops->add_email_code(st, &c, now + 300), 0);
    ASSERT_EQ(ops->take_email_send(st, "u1", "login", now, 60), 0);
    ASSERT_EQ(ops->take_email_send(st, "u1", "login", now + 59, 60), -1);
    ASSERT_EQ(ops->take_email_send(st, "u1", "login", now + 60, 60), 0);

    /* Asking again gives the same one, for this purpose only */
    ForgoAuthStoreEmailCode c2 = c;
    snprintf(c2.nonce, sizeof(c2.nonce), "n2");
    ASSERT_EQ(ops->add_email_code(st, &c2, now + 300), -1);
    ASSERT_STR_EQ(ops->find_email_code(st, "u1", "login")->nonce, "n1");
    ASSERT(!ops->find_email_code(st, "u1", "change"));
    ASSERT(!ops->find_email_code(st, "u2", "login"));

    /* Once it has little time left it is replaced */
    ASSERT_EQ(ops->add_email_code(st, &c2, now + 900), 0);
    ASSERT_STR_EQ(ops->find_email_code(st, "u1", "login")->nonce, "n2");

    ASSERT_EQ(ops->use_email_code(st, "u1", "login", "n1"), -1);
    ASSERT_EQ(ops->use_email_code(st, "u1", "login", "n2"), 0);
    ASSERT_EQ(ops->use_email_code(st, "u1", "login", "n2"), -1);
    ASSERT_EQ(ops->add_email_code(st, &c, now + 300), 0); /* used: a new one */
    ASSERT_EQ(ops->find_email_code(st, "u1", "login")->used, 0);
    st->ops->destroy(st);
}

TEST(store_removed_client_hides_no_other) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient c = {0};
    for (int i = 0; i < 200; i++) {
        snprintf(c.client_id, sizeof(c.client_id), "c%d", i);
        ASSERT_EQ(st->ops->put_client(st, &c), 0);
    }
    for (int i = 0; i < 200; i += 2) {
        snprintf(c.client_id, sizeof(c.client_id), "c%d", i);
        ASSERT_EQ(st->ops->remove_client(st, c.client_id), 0);
    }
    for (int i = 0; i < 200; i++) {
        snprintf(c.client_id, sizeof(c.client_id), "c%d", i);
        ASSERT_EQ(st->ops->find_client(st, c.client_id) != NULL, i % 2);
    }
    st->ops->destroy(st);
}

TEST(store_failed_logins_lock_a_place_for_longer_each_time) {
    ForgoAuthStore *st = new_store();
    const ForgoAuthStoreOps *ops = st->ops;
    add_test_user(st, "usr_1", "one");
    time_t now = 1800000000;
    int lasts = 300;
    for (int lock = 0; lock < 10; lock++) {
        for (int i = 0; i < 3; i++) {
            ASSERT_EQ(ops->is_login_locked(st, "usr_1", "net:a", now), 0);
            ASSERT_EQ(ops->count_login_failure(st, "usr_1", "net:a", 3, now), 0);
        }
        ASSERT_EQ(ops->is_login_locked(st, "usr_1", "net:a", now + lasts - 1), 1);
        ASSERT_EQ(ops->is_login_locked(st, "usr_1", "net:b", now), 0);
        ASSERT_EQ(ops->is_login_locked(st, "usr_2", "net:a", now), 0);
        now += lasts;
        lasts = lock < 7 ? 2 * lasts : 86400;
        /* 300 << 8 is 76800: the last step before a day */
        if (lock == 7)
            lasts = 86400;
    }

    /* The lock doesn't end with a login, but the count does */
    ASSERT_EQ(ops->clear_login_failures(st, "usr_1", "net:a"), 0);
    ASSERT_EQ(ops->clear_login_failures(st, "usr_1", "net:none"), 0);
    for (int i = 0; i < 3; i++)
        ASSERT_EQ(ops->count_login_failure(st, "usr_1", "net:a", 3, now), 0);
    ASSERT_EQ(ops->is_login_locked(st, "usr_1", "net:a", now + 299), 1);
    ASSERT_EQ(ops->is_login_locked(st, "usr_1", "net:a", now + 300), 0);

    /* A pause of days is no way to begin anew, but one of a month is */
    ASSERT_EQ(ops->purge(st, now + 172801), 0);
    now += 2592001;
    for (int i = 0; i < 3; i++) {
        ASSERT_EQ(ops->is_login_locked(st, "usr_1", "net:a", now), 0);
        ASSERT_EQ(ops->count_login_failure(st, "usr_1", "net:a", 3, now), 0);
    }
    ASSERT_EQ(ops->is_login_locked(st, "usr_1", "net:a", now + 299), 1);
    ASSERT_EQ(ops->is_login_locked(st, "usr_1", "net:a", now + 300), 0);

    ASSERT_EQ(ops->purge(st, now + 2592001), 1);
    ASSERT_EQ(ops->is_login_locked(st, "usr_1", "net:a", now), 0);
    ASSERT_EQ(ops->count_login_failure(st, "usr_1", "net:a", 1, now), 0);
    ASSERT_EQ(ops->remove_user(st, "usr_1"), 0);
    ASSERT_EQ(ops->is_login_locked(st, "usr_1", "net:a", now), 0);
    st->ops->destroy(st);
}

TEST(store_ending_a_users_logins_ends_those_about_to_begin) {
    ForgoAuthStore *st = new_store();
    const ForgoAuthStoreOps *ops = st->ops;
    time_t later = time(NULL) + 600;
    add_test_user(st, "usr_1", "one");
    ForgoAuthStoreAuthCode a = {.expires_at = later};
    ForgoAuthStoreDeviceCode d = {.expires_at = later};
    snprintf(a.client_id, sizeof(a.client_id), "app");
    snprintf(d.client_id, sizeof(d.client_id), "app");
    static const char *const CODES[] = {"used", "unused", "others"};
    for (int i = 0; i < 3; i++) {
        snprintf(a.code, sizeof(a.code), "%s", CODES[i]);
        snprintf(a.user_id, sizeof(a.user_id), i == 2 ? "usr_2" : "usr_1");
        ASSERT_EQ(ops->add_auth_code(st, &a), 0);
        snprintf(d.device_code, sizeof(d.device_code), "d-%s", CODES[i]);
        snprintf(d.user_code, sizeof(d.user_code), "CODE-000%d", i);
        ASSERT_EQ(ops->add_device_code(st, &d), 0);
    }
    ForgoAuthStoreSession next = next_session("s1", "rt-1");
    snprintf(next.user_id, sizeof(next.user_id), "usr_1");
    ASSERT_EQ(ops->consume_auth_code(st, "used", &next), 0);
    ASSERT_EQ(ops->approve_device_code(st, "CODE-0001", "usr_1", ""), 0);
    ASSERT_EQ(ops->approve_device_code(st, "CODE-0002", "usr_2", ""), 0);

    ASSERT_EQ(ops->revoke_sessions_for_user(st, "usr_1"), 1);
    ASSERT(ops->find_auth_code(st, "used"));
    ASSERT(!ops->find_auth_code(st, "unused"));
    ASSERT(ops->find_auth_code(st, "others"));
    ASSERT(ops->find_device_code(st, "d-used")); /* not approved: nobody's */
    ASSERT(!ops->find_device_code(st, "d-unused"));
    ASSERT(ops->find_device_code(st, "d-others"));
    ForgoAuthStoreSession more = next_session("s2", "rt-2");
    ASSERT_EQ(ops->consume_auth_code(st, "unused", &more), 1);
    ASSERT(!ops->find_session(st, "rt-2"));
    st->ops->destroy(st);
}

TEST(store_totp_setup_is_one_step) {
    ForgoAuthStore *st = new_store();
    add_test_user(st, "usr_1", "one");
    static const int FROM[] = {FORGO_AUTH_STORE_USER_SETUP_REQUIRED,
                               FORGO_AUTH_STORE_USER_EMAIL_UNVERIFIED,
                               FORGO_AUTH_STORE_USER_DISABLED};
    for (int i = 0; i < 3; i++) {
        ASSERT_EQ(st->ops->set_user_status(st, "usr_1", -1, FROM[i]), 0);
        ForgoAuthStoreUser u = *st->ops->find_user(st, "usr_1");
        u.totp_secret_enc_len = 20;
        u.totp_last_step = 1000 + (uint64_t)i;
        ASSERT_EQ(st->ops->set_user_totp(st, &u), 0);
        other_calls(st);
        const ForgoAuthStoreUser *f = st->ops->find_user(st, "usr_1");
        ASSERT_EQ(f->totp_last_step, 1000 + i);
        ASSERT_EQ(f->status, i == 2 ? FORGO_AUTH_STORE_USER_DISABLED : FORGO_AUTH_STORE_USER_ACTIVE);
        /* The code that confirmed it isn't one to log in with */
        ASSERT_EQ(st->ops->use_totp_step(st, "usr_1", 1000 + (uint64_t)i), -1);
    }
    st->ops->destroy(st);
}

TEST(store_user_changes_leave_the_rest_alone) {
    ForgoAuthStore *st = new_store();
    add_test_user(st, "usr_1", "one");
    add_test_user(st, "usr_2", "two");
    int active = FORGO_AUTH_STORE_USER_ACTIVE;
    int disabled = FORGO_AUTH_STORE_USER_DISABLED;

    /* A request reads the user. Then an admin disables them, and someone logs
       in. What the request saves from its copy undoes neither. */
    ForgoAuthStoreUser u = *st->ops->find_user(st, "usr_1");
    ASSERT_EQ(st->ops->set_user_status(st, "usr_1", -1, disabled), 0);
    ASSERT_EQ(st->ops->use_totp_step(st, "usr_1", 77), 0);
    ASSERT_EQ(st->ops->set_user_display_name(st, "usr_1", "New"), 0);
    ASSERT_EQ(st->ops->set_user_username(st, "usr_1", "uno"), 0);
    memset(u.totp_secret_enc, 7, 20);
    u.totp_secret_enc_len = 20;
    ASSERT_EQ(st->ops->set_user_totp(st, &u), 0);
    memset(u.email_hash, 5, 32);
    memset(u.email_enc, 6, 9);
    u.email_enc_len = 9;
    u.has_email = 1;
    u.email_verified = 0;
    ASSERT_EQ(st->ops->set_user_email(st, &u), 0);
    other_calls(st);
    const ForgoAuthStoreUser *f = st->ops->find_user_by_username(st, "uno");
    ASSERT_NOT_NULL(f);
    ASSERT_EQ(f->status, disabled);
    ASSERT_STR_EQ(f->display_name, "New");
    ASSERT_EQ(f->totp_secret_enc_len, 20);
    ASSERT_EQ(f->totp_secret_enc[19], 7);
    ASSERT_EQ(f->totp_last_step, 77);
    ASSERT_EQ(f->email_enc_len, 9);
    ASSERT_EQ(f->email_hash[31], 5);
    ASSERT_EQ(f->email_verified, 0);

    /* A step from one status to another happens only from that status */
    ASSERT_EQ(st->ops->set_user_status(st, "usr_1", FORGO_AUTH_STORE_USER_SETUP_REQUIRED, active), -1);
    ASSERT_EQ(st->ops->find_user(st, "usr_1")->status, disabled);
    ASSERT_EQ(st->ops->use_recovery_code(st, "usr_1", 1, active), -1);
    ASSERT_EQ(st->ops->find_user(st, "usr_1")->recovery_used_mask, 0);

    /* A link verifies only the address it was sent to */
    uint8_t other[32] = {1};
    ASSERT_EQ(st->ops->set_email_verified(st, "usr_1", other, 1), -1);
    ASSERT_EQ(st->ops->find_user(st, "usr_1")->email_verified, 0);
    ASSERT_EQ(st->ops->set_email_verified(st, "usr_1", u.email_hash, 1), 0);
    ASSERT_EQ(st->ops->set_email_verified(st, "usr_1", NULL, 0), 0);
    ASSERT_EQ(st->ops->find_user(st, "usr_1")->email_verified, 0);

    ASSERT_EQ(st->ops->set_user_username(st, "usr_1", "two"), -1);
    ASSERT_EQ(st->ops->set_user_display_name(st, "usr_none", "x"), -1);
    st->ops->destroy(st);
}

static void add_test_session(ForgoAuthStore *st, const char *token,
                             const char *family, const char *user) {
    ForgoAuthStoreSession s = {0};
    snprintf(s.refresh_token, sizeof(s.refresh_token), "%s", token);
    snprintf(s.session_id, sizeof(s.session_id), "%s", family);
    snprintf(s.user_id, sizeof(s.user_id), "%s", user);
    s.expires_at = time(NULL) + 60;
    ASSERT_EQ(st->ops->add_session(st, &s), 0);
}

TEST(store_sessions_are_revoked_by_family_and_user) {
    ForgoAuthStore *st = new_store();
    add_test_session(st, "a1", "fam-a", "usr_1");
    add_test_session(st, "a2", "fam-a", "usr_1");
    add_test_session(st, "b1", "fam-b", "usr_1");
    add_test_session(st, "c1", "fam-c", "usr_2");
    ASSERT_EQ(st->ops->revoke_session_family(st, "fam-a"), 2);
    ASSERT_EQ(st->ops->revoke_session_family(st, "fam-a"), 0);
    ASSERT_EQ(st->ops->find_session(st, "a2")->revoked, 1);
    ASSERT_EQ(st->ops->find_session(st, "b1")->revoked, 0);
    ASSERT_EQ(st->ops->revoke_sessions_for_user(st, "usr_1"), 1);
    ASSERT_EQ(st->ops->find_session(st, "c1")->revoked, 0);
    st->ops->destroy(st);
}

TEST(store_removing_a_user_takes_what_is_theirs) {
    ForgoAuthStore *st = new_store();
    add_test_user(st, "usr_1", "one");
    add_test_user(st, "usr_2", "two");
    add_test_session(st, "t1", "f1", "usr_1");
    add_test_session(st, "t2", "f2", "usr_2");
    ForgoAuthStoreUserSession us = {0};
    snprintf(us.session_id, sizeof(us.session_id), "sid");
    snprintf(us.user_id, sizeof(us.user_id), "usr_1");
    us.expires_at = time(NULL) + 60;
    ASSERT_EQ(st->ops->add_user_session(st, &us), 0);
    ASSERT_EQ(st->ops->add_user_role(st, "usr_1", "shop", "app:admin"), 0);
    ASSERT_EQ(st->ops->remove_user(st, "usr_1"), 0);
    ASSERT_NULL(st->ops->find_user(st, "usr_1"));
    ASSERT_NULL(st->ops->find_session(st, "t1"));
    ASSERT_NULL(st->ops->find_user_session(st, "sid"));
    ForgoAuthStoreUserRole roles[4];
    ASSERT_EQ(st->ops->list_user_roles(st, "usr_1", NULL, roles, 4), 0);
    ASSERT_NOT_NULL(st->ops->find_session(st, "t2"));
    ASSERT_EQ(st->ops->remove_user(st, "usr_1"), -1);
    st->ops->destroy(st);
}

TEST(store_audit_filter_takes_any_number_of_prefixes) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreAuditEvent e = {0};
    snprintf(e.event, sizeof(e.event), "user.login");
    ASSERT_EQ(st->ops->add_audit_event(st, &e), 0);
    char many[4000] = "";
    for (size_t i = 0; i + 3 < sizeof(many); i += 2)
        memcpy(many + i, "a,", 3);
    const char *filters[] = {many, ",,,user.,,", ",", "user.,x"};
    int found[] = {0, 1, 1, 1};
    for (int i = 0; i < 4; i++) {
        ForgoAuthStoreAuditFilter f = {.event_prefix = filters[i], .severity = -1};
        ForgoAuthStoreAuditEvent out[4];
        ForgoAuthStoreListQuery q = {.limit = 4, .status_filter = -1};
        ForgoAuthStoreListResult r = {0};
        /* Too many for a query: refused, and not half of them */
        int n = st->ops->list_audit_events(st, &f, out, 4);
        ASSERT(n == found[i] || (i == 0 && n == -1));
        ASSERT_EQ(st->ops->list_audit_events_q(st, &q, &f, out, 4, &r), n);
        ASSERT_EQ(st->failed, 0);
        st->ops->count_audit_events(st, filters[i], 0);
    }
    st->ops->destroy(st);
}

TEST(store_works_again_after_a_disconnect) {
#if !defined(TEST_STORE_SQLITE) /* in memory: nothing would be left */
    ForgoAuthStore *st = new_store();
    add_test_user(st, "usr_1", "one");
    st->ops->disconnect(st);
    ASSERT_EQ(st->ops->connect(st), 0);
    ASSERT_NOT_NULL(st->ops->find_user(st, "usr_1"));
    st->ops->disconnect(st);
    st->ops->destroy(st);
#endif
}

TEST(store_recovery_code_is_used_once) {
    ForgoAuthStore *st = new_store();
    add_test_user(st, "usr_1", "one");
    int setup = FORGO_AUTH_STORE_USER_SETUP_REQUIRED;
    ASSERT_EQ(st->ops->use_recovery_code(st, "usr_1", 3, setup), 0);
    ASSERT_EQ(st->ops->use_recovery_code(st, "usr_1", 3, setup), -1);
    ASSERT_EQ(st->ops->use_recovery_code(st, "usr_1", 0, setup), 0);
    other_calls(st);
    const ForgoAuthStoreUser *u = st->ops->find_user(st, "usr_1");
    ASSERT_EQ(u->recovery_used_mask, 9);
    ASSERT_EQ(u->status, setup);
    st->ops->destroy(st);
}

TEST(store_session_keeps_its_pending_totp) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUserSession s = {0};
    snprintf(s.session_id, sizeof(s.session_id), "sid");
    snprintf(s.user_id, sizeof(s.user_id), "usr_1");
    s.expires_at = time(NULL) + 60;
    ASSERT_EQ(st->ops->add_user_session(st, &s), 0);
    ASSERT_EQ(st->ops->set_session_totp(st, "sid", "abcd"), 0);
    other_calls(st);
    ASSERT_STR_EQ(st->ops->find_user_session(st, "sid")->pending_totp_hex, "abcd");
    ASSERT_EQ(st->ops->set_session_totp(st, "none", "abcd"), -1);
    st->ops->destroy(st);
}

TEST(store_versions_lose_no_change) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient c = make_client("app");
    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    ForgoAuthStoreClient one = *st->ops->find_client(st, "app"), two = one;
    ASSERT_EQ(one.version, 1);
    snprintf(one.description, sizeof(one.description), "one");
    snprintf(two.description, sizeof(two.description), "two");
    ASSERT_EQ(st->ops->put_client(st, &one), 0);
    ASSERT_EQ(st->ops->put_client(st, &two), 1);
    ASSERT_STR_EQ(st->ops->find_client(st, "app")->description, "one");
    ASSERT_EQ(st->ops->find_client(st, "app")->version, 2);

    ForgoAuthStoreDomain d = {0};
    snprintf(d.domain_id, sizeof(d.domain_id), "dom");
    ASSERT_EQ(st->ops->put_domain(st, &d), 0);
    d = *st->ops->find_domain(st, "dom");
    ASSERT_EQ(st->ops->put_domain(st, &d), 0);
    ASSERT_EQ(st->ops->put_domain(st, &d), 1);
    /* Removed meanwhile */
    d = *st->ops->find_domain(st, "dom");
    ASSERT_EQ(st->ops->remove_domain(st, "dom", NULL), 0);
    ASSERT_EQ(st->ops->put_domain(st, &d), 1);
    ASSERT_NULL(st->ops->find_domain(st, "dom"));
    st->ops->destroy(st);
}

TEST(store_removing_a_domain_takes_what_is_in_it) {
    ForgoAuthStore *st = new_store();
    add_test_user(st, "usr_1", "one");
    ForgoAuthStoreDomain d = {0};
    const char *ids[] = {"a", "b"};
    for (int i = 0; i < 2; i++) {
        snprintf(d.domain_id, sizeof(d.domain_id), "%s", ids[i]);
        ASSERT_EQ(st->ops->put_domain(st, &d), 0);
        ForgoAuthStoreClient c = make_client(ids[i]);
        snprintf(c.domain_id, sizeof(c.domain_id), "%s", ids[i]);
        ASSERT_EQ(st->ops->put_client(st, &c), 0);
        ASSERT_EQ(st->ops->add_user_role(st, "usr_1", ids[i], "admin"), 0);
        ForgoAuthStoreSession s = {0};
        snprintf(s.session_id, sizeof(s.session_id), "f%s", ids[i]);
        snprintf(s.refresh_token, sizeof(s.refresh_token), "t%s", ids[i]);
        snprintf(s.client_id, sizeof(s.client_id), "%s", ids[i]);
        s.expires_at = time(NULL) + 60;
        ASSERT_EQ(st->ops->add_session(st, &s), 0);
    }
    ForgoAuthStoreRemoved removed;
    ASSERT_EQ(st->ops->is_family_active(st, "fa"), 1);
    ASSERT_EQ(st->ops->remove_domain(st, "a", &removed), 0);
    ASSERT_EQ(removed.clients, 1);
    ASSERT_EQ(removed.user_roles, 1);
    ASSERT_NULL(st->ops->find_client(st, "a"));
    ASSERT_NULL(st->ops->find_session(st, "ta"));
    ASSERT_EQ(st->ops->is_family_active(st, "fa"), 0);
    ASSERT_NOT_NULL(st->ops->find_client(st, "b"));
    ASSERT_NOT_NULL(st->ops->find_session(st, "tb"));
    ForgoAuthStoreUserRole roles[4];
    ASSERT_EQ(st->ops->list_user_roles(st, "usr_1", NULL, roles, 4), 1);
    ASSERT_STR_EQ(roles[0].domain_id, "b");
    ASSERT_EQ(st->ops->list_user_roles(st, NULL, "b", roles, 4), 1);
    ASSERT_EQ(st->ops->list_user_roles(st, "usr_1", "a", roles, 4), 0);
    st->ops->destroy(st);
}

TEST(store_settings) {
    ForgoAuthStore *st = new_store();
    char name[160], value[80];
    ASSERT_EQ(st->ops->set_setting(st, "f:b", "1", ""), 0);
    ASSERT_EQ(st->ops->set_setting(st, "f:a", "2", ""), 0);
    ASSERT_EQ(st->ops->set_setting(st, "g:a", "3", ""), 0);
    ASSERT_EQ(st->ops->next_setting(st, "f:", "", name, sizeof(name)), 1);
    ASSERT_STR_EQ(name, "f:a");
    char after[160];
    memcpy(after, name, sizeof(after));
    ASSERT_EQ(st->ops->next_setting(st, "f:", after, name, sizeof(name)), 1);
    ASSERT_STR_EQ(name, "f:b");
    memcpy(after, name, sizeof(after));
    ASSERT_EQ(st->ops->next_setting(st, "f:", after, name, sizeof(name)), 0);
    /* "" removes it */
    ASSERT_EQ(st->ops->set_setting(st, "f:a", "", "x"), -1);
    ASSERT_EQ(st->ops->set_setting(st, "f:a", "", "2"), 0);
    ASSERT_EQ(st->ops->get_setting(st, "f:a", value, sizeof(value)), 0);
    ASSERT_EQ(st->ops->set_setting(st, "f:a", "4", ""), 0);
    st->ops->destroy(st);
}

TEST(store_duplicates_are_refused) {
    ForgoAuthStore *st = new_store();
    add_test_user(st, "usr_1", "one");
    ForgoAuthStoreUser u = {0};
    snprintf(u.user_id, sizeof(u.user_id), "usr_2");
    snprintf(u.username, sizeof(u.username), "one");
    ASSERT_EQ(st->ops->add_user(st, &u), -1);
    ForgoAuthStoreDomain d = {0};
    snprintf(d.domain_id, sizeof(d.domain_id), "dom");
    ASSERT_EQ(st->ops->put_domain(st, &d), 0);
    ASSERT_EQ(st->ops->put_domain(st, &d), 1);
    st->ops->destroy(st);
}

TEST(store_verified_address_has_one_owner) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUser a = {.user_id = "usr_a", .username = "a", .has_email = 1, .email_hash = {1}};
    ForgoAuthStoreUser b = {.user_id = "usr_b", .username = "b", .has_email = 1, .email_hash = {1}};
    ASSERT_EQ(st->ops->add_user(st, &a), 0);
    ASSERT_EQ(st->ops->add_user(st, &b), 0);
    ASSERT_EQ(st->ops->set_email_verified(st, "usr_a", NULL, 1), 0);
    ASSERT_EQ(st->ops->set_email_verified(st, "usr_a", NULL, 1), 0);
    ASSERT_EQ(st->ops->set_email_verified(st, "usr_b", NULL, 1), -1);
    b.email_verified = 1;
    ASSERT_EQ(st->ops->set_user_email(st, &b), -1);
    snprintf(b.user_id, sizeof(b.user_id), "usr_c");
    snprintf(b.username, sizeof(b.username), "c");
    ASSERT_EQ(st->ops->add_user(st, &b), -1);
    ASSERT_STR_EQ(st->ops->find_user_by_email_hash(st, b.email_hash)->user_id, "usr_a");
    ASSERT_EQ(st->ops->set_email_verified(st, "usr_a", NULL, 0), 0);
    ASSERT_EQ(st->ops->set_email_verified(st, "usr_b", NULL, 1), 0);
    st->ops->destroy(st);
}

TEST(store_purge_takes_only_what_expired) {
    ForgoAuthStore *st = new_store();
    time_t now = time(NULL);
    for (int old = 0; old <= 1; old++) {
        time_t expires = old ? now - 100000 : now + 100;
        const char *name = old ? "old" : "new";
        ForgoAuthStoreAuthCode ac = {.expires_at = expires};
        ForgoAuthStoreDeviceCode dc = {.expires_at = expires};
        ForgoAuthStoreSession s = {.expires_at = expires};
        ForgoAuthStoreUserSession us = {.expires_at = expires};
        snprintf(ac.code, sizeof(ac.code), "%s", name);
        snprintf(dc.device_code, sizeof(dc.device_code), "%s", name);
        snprintf(dc.user_code, sizeof(dc.user_code), "%s", name);
        snprintf(s.refresh_token, sizeof(s.refresh_token), "%s", name);
        snprintf(us.session_id, sizeof(us.session_id), "%s", name);
        ASSERT_EQ(st->ops->add_auth_code(st, &ac), 0);
        ASSERT_EQ(st->ops->add_device_code(st, &dc), 0);
        ASSERT_EQ(st->ops->add_session(st, &s), 0);
        ASSERT_EQ(st->ops->add_user_session(st, &us), 0);
        ASSERT_EQ(st->ops->add_revoked_token(st, name, expires), 0);
    }
    ASSERT_EQ(st->ops->purge(st, now), 5);
    ASSERT_EQ(st->ops->purge(st, now), 0);
    ASSERT_NOT_NULL(st->ops->find_auth_code(st, "new"));
    ASSERT_NOT_NULL(st->ops->find_device_code(st, "new"));
    ASSERT_NOT_NULL(st->ops->find_session(st, "new"));
    ASSERT_NOT_NULL(st->ops->find_user_session(st, "new"));
    ASSERT_EQ(st->ops->is_token_revoked(st, "new"), 1);
    ASSERT_NULL(st->ops->find_session(st, "old"));
    st->ops->destroy(st);
}

#if defined(TEST_STORE_SQLITE) || defined(TEST_STORE_POSTGRES)
#define OLD_DB "test_store_migrated.db"
#if defined(TEST_STORE_SQLITE)
#include <sqlite3.h>
#define MIGRATIONS "migrations/sqlite/"
#define OLD_HASH "zeroblob(32)"

static int run_sql(const char *sql) {
    sqlite3 *db;
    char *err = NULL;
    int rc = sqlite3_open(OLD_DB, &db) == SQLITE_OK ? sqlite3_exec(db, sql, NULL, NULL, &err) : 1;
    if (rc)
        fprintf(stderr, "    %s\n", err ? err : "can't open");
    sqlite3_free(err);
    sqlite3_close(db);
    return rc;
}

static ForgoAuthStore *open_old(void) {
    return forgo_auth_store_sqlite_create(OLD_DB);
}
#else
#define MIGRATIONS "migrations/postgres/"
#define OLD_HASH "repeat('0', 64)"

static int run_sql(const char *sql) {
    PGconn *conn = PQconnectdb(getenv("TEST_POSTGRES_URI"));
    PQclear(PQexec(conn, "SET client_min_messages = error"));
    PGresult *res = PQexec(conn, sql);
    int ok = PQresultStatus(res) == PGRES_COMMAND_OK;
    if (!ok)
        fprintf(stderr, "    %s\n", PQerrorMessage(conn));
    PQclear(res);
    PQfinish(conn);
    return !ok;
}

static ForgoAuthStore *open_old(void) {
    return forgo_auth_store_postgres_create(getenv("TEST_POSTGRES_URI"));
}
#endif

static int run_migration(const char *name) {
    char path[128];
    static char sql[65536];
    snprintf(path, sizeof(path), MIGRATIONS "%s.sql", name);
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    sql[fread(sql, 1, sizeof(sql) - 1, f)] = '\0';
    fclose(f);
    return run_sql(sql);
}

/* The server updates a database that has the older migrations. With the last
   one applied too, there is nothing left to do. */
TEST(store_older_schema_is_updated) {
    for (int by_hand = 0; by_hand <= 1; by_hand++) {
        ForgoAuthStore *st = new_store(); /* empties PostgreSQL */
        st->ops->destroy(st);
        (void)remove(OLD_DB);
#if defined(TEST_STORE_POSTGRES)
        ASSERT_EQ(run_sql("DROP SCHEMA public CASCADE; CREATE SCHEMA public;"), 0);
#endif
        ASSERT_EQ(run_migration("001_initial"), 0);
        ASSERT_EQ(run_migration("002_login_state"), 0);
        ASSERT_EQ(run_migration("003_login_nonce"), 0);
        ASSERT_EQ(run_migration("004_email_codes"), 0);
        ASSERT_EQ(run_migration("005_settings"), 0);
        ASSERT_EQ(run_sql(
            "INSERT INTO users (user_id, username, display_name, status, created_at) VALUES ('usr_1', 'one', 'One', 1, 5);"
            "INSERT INTO clients (client_id, secret_hash, has_secret) VALUES ('app', " OLD_HASH ", 1);"
            "INSERT INTO clients (client_id) VALUES ('alone');"
            "INSERT INTO domains (domain_id, display_name, created_at) VALUES ('shop', 'Shop', 5);"
            "INSERT INTO domain_clients (domain_id, client_id) VALUES ('shop', 'app');"
            "INSERT INTO user_roles (user_id, role_name, assigned_at) VALUES ('usr_1', 'admin', 7);"), 0);
        if (by_hand)
            ASSERT_EQ(run_migration("006_records"), 0);
        for (int again = 0; again <= 1; again++) {
            st = open_old();
            ASSERT_NOT_NULL(st);
            const ForgoAuthStoreClient *c = st->ops->find_client(st, "app");
            ASSERT_NOT_NULL(c);
            ASSERT_STR_EQ(c->domain_id, "shop");
            ASSERT_EQ(c->version, 1);
            ASSERT_STR_EQ(st->ops->find_client(st, "alone")->domain_id, "");
            const ForgoAuthStoreDomain *d = st->ops->find_domain(st, "shop");
            ASSERT_NOT_NULL(d);
            ASSERT_EQ(d->num_roles + d->members_only, 0);
            ASSERT_EQ(d->created_at, 5);
            ForgoAuthStoreUserRole roles[2];
            ASSERT_EQ(st->ops->list_user_roles(st, "usr_1", "", roles, 2), 1);
            ASSERT_STR_EQ(roles[0].role_name, "admin");
            ASSERT_EQ(roles[0].assigned_at, 7);
            /* The same role in two domains */
            ASSERT_EQ(st->ops->add_user_role(st, "usr_1", "shop", "admin"), again);
            ASSERT_EQ(st->ops->add_user_role(st, "usr_1", "", "admin"), 1);
            if (again) {
                /* The files of migrations/ have a foreign key for this */
                ForgoAuthStoreUserSession us = {.session_id = "s1", .user_id = "usr_1",
                                                .expires_at = time(NULL) + 60};
                ASSERT_EQ(st->ops->add_user_session(st, &us), 0);
                ASSERT_EQ(st->ops->remove_user(st, "usr_1"), 0);
                /* Rules that can't be read: nobody can use it, but it can go */
                ASSERT_EQ(run_sql("UPDATE domains SET rules='{\"scopes\":[{\"name\":\"a b\"}]}'"
                                  " WHERE domain_id='shop'"), 0);
                ForgoAuthStoreDomain *all = calloc(2, sizeof(*all));
                ASSERT_NULL(st->ops->find_domain(st, "shop"));
                ASSERT_EQ(st->failed, 0);
                ASSERT_EQ(st->ops->list_domains(st, all, 2), 1);
                ASSERT_EQ(all[0].unreadable, 1);
                ASSERT_EQ(st->ops->remove_domain(st, "shop", NULL), 0);
                ASSERT_EQ(st->ops->list_domains(st, all, 2), 0);
                free(all);
            }
            st->ops->destroy(st);
        }
    }
    (void)remove(OLD_DB);
}

/* That the store failed isn't the same as "there is none" or "taken" */
TEST(store_says_when_it_failed) {
    ForgoAuthStore *st = new_store();
    st->ops->destroy(st);
    (void)remove(OLD_DB);
    st = open_old();
    ASSERT_NOT_NULL(st);
    add_test_user(st, "usr_1", "one");
    ForgoAuthStoreUser twice = *st->ops->find_user(st, "usr_1");
    ASSERT_EQ(st->ops->add_user(st, &twice), -1);
    ASSERT_NULL(st->ops->find_user(st, "usr_2"));
#if defined(TEST_STORE_POSTGRES)
    snprintf(twice.username, sizeof(twice.username), "\xff");
    ASSERT_NULL(st->ops->find_user_by_username(st, twice.username));
#endif
    ASSERT_EQ(st->failed, 0);

    ASSERT_EQ(run_sql("ALTER TABLE users RENAME TO away; ALTER TABLE settings RENAME TO away2;"), 0);
    ASSERT_NULL(st->ops->find_user(st, "usr_1"));
    ASSERT_EQ(st->failed, 1);
    st->failed = 0;
    char value[80];
    ASSERT_EQ(st->ops->get_setting(st, "x", value, sizeof(value)), -1);
    ASSERT_EQ(st->failed, 1);
    ASSERT_EQ(run_sql("ALTER TABLE away RENAME TO users; ALTER TABLE away2 RENAME TO settings;"), 0);
    st->failed = 0;
    ASSERT_NOT_NULL(st->ops->find_user(st, "usr_1"));

#if defined(TEST_STORE_POSTGRES)
    /* A connection that was cut is made again before anything is sent on it */
    PGconn *conn = PQconnectdb(getenv("TEST_POSTGRES_URI"));
    PQclear(PQexec(conn, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                         " WHERE datname=current_database() AND pid<>pg_backend_pid()"));
    PQfinish(conn);
    usleep(200000);
    ASSERT_NOT_NULL(st->ops->find_user(st, "usr_1"));
    ASSERT_EQ(st->failed, 0);
#else
    /* A copy while it is open */
    char why[128];
    (void)remove(OLD_DB ".copy");
    ASSERT_EQ(forgo_auth_store_sqlite_backup(OLD_DB, OLD_DB ".copy", why, sizeof(why)), 0);
    ASSERT_EQ(forgo_auth_store_sqlite_backup(OLD_DB, OLD_DB ".copy", why, sizeof(why)), -1);
    ASSERT_EQ(forgo_auth_store_sqlite_backup("nowhere/x.db", "y", why, sizeof(why)), -1);
    ForgoAuthStore *copy = forgo_auth_store_sqlite_create(OLD_DB ".copy");
    ASSERT_NOT_NULL(copy);
    ASSERT_NOT_NULL(copy->ops->find_user(copy, "usr_1"));
    copy->ops->destroy(copy);
    (void)remove(OLD_DB ".copy");
#endif
    st->ops->destroy(st);
    (void)remove(OLD_DB);
}

#if defined(TEST_STORE_POSTGRES)
/* Nobody waits for long, whoever holds what */
TEST(store_postgres_waits_only_for_a_moment) {
    ForgoAuthStore *st = new_store();
    add_test_user(st, "usr_1", "one");
    PGconn *other = PQconnectdb(getenv("TEST_POSTGRES_URI"));
    PQclear(PQexec(other, "BEGIN; LOCK TABLE users IN ACCESS EXCLUSIVE MODE"));
    time_t start = time(NULL);
    ASSERT_NULL(st->ops->find_user(st, "usr_1"));
    ASSERT_EQ(st->failed, 1);
    ASSERT(time(NULL) - start < 8);
    PQclear(PQexec(other, "ROLLBACK"));
    st->failed = 0;
    ASSERT_NOT_NULL(st->ops->find_user(st, "usr_1"));

    /* A start while somebody reads everything, as a backup does: it has
       nothing to change, so it waits for nobody and nobody waits for it */
    PQclear(PQexec(other, "BEGIN; LOCK TABLE users, clients, domains IN ACCESS SHARE MODE"));
    start = time(NULL);
    ForgoAuthStore *second = open_old();
    ASSERT_NOT_NULL(second);
    ASSERT(time(NULL) - start < 3);
    second->ops->destroy(second);
    PQfinish(other);
    ASSERT_EQ(st->failed, 0);
    st->ops->destroy(st);
}
#endif

/* What an older version let happen doesn't keep the server from starting */
TEST(store_starts_with_an_address_verified_twice) {
    ForgoAuthStore *st = new_store();
    st->ops->destroy(st);
    (void)remove(OLD_DB);
    st = open_old();
    ASSERT_NOT_NULL(st);
    ForgoAuthStoreUser a = {.user_id = "usr_a", .username = "a", .has_email = 1, .email_verified = 1, .email_hash = {1}};
    ForgoAuthStoreUser b = {.user_id = "usr_b", .username = "b", .has_email = 1, .email_verified = 1, .email_hash = {2}};
    ASSERT_EQ(st->ops->add_user(st, &a), 0);
    ASSERT_EQ(st->ops->add_user(st, &b), 0);
    st->ops->destroy(st);
    ASSERT_EQ(run_sql("DELETE FROM settings; DROP INDEX idx_users_verified_email; UPDATE users SET email_hash="
                      "(SELECT email_hash FROM users WHERE user_id='usr_a');"), 0);
    st = open_old();
    ASSERT_NOT_NULL(st);
    ASSERT_EQ(st->ops->set_email_verified(st, "usr_b", NULL, 0), 0);
    st->ops->destroy(st);
    st = open_old();
    ASSERT_NOT_NULL(st);
    ASSERT_EQ(st->ops->set_email_verified(st, "usr_b", NULL, 1), -1);
    st->ops->destroy(st);
    (void)remove(OLD_DB);
}
#endif

#if defined(TEST_STORE_SQLITE)

/* A database made before columns were added gets them, and keeps its rows. */
TEST(store_sqlite_old_database_is_updated) {
    char path[] = "test_store_old.db";
    (void)remove(path);
    ForgoAuthStore *st = forgo_auth_store_sqlite_create(path);
    ASSERT_NOT_NULL(st);
    add_test_user(st, "usr_1", "one");
    st->ops->destroy(st);
    sqlite3 *db;
    ASSERT_EQ(sqlite3_open(path, &db), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(db,
                           "DROP TABLE login_failures;"
                           "ALTER TABLE auth_codes DROP COLUMN nonce;"
                           "ALTER TABLE user_sessions DROP COLUMN"
                           " pending_totp_hex;",
                           NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(db);
    for (int i = 1; i <= 2; i++) { /* the second time, nothing to add */
        st = forgo_auth_store_sqlite_create(path);
        ASSERT_NOT_NULL(st);
        ASSERT_EQ(st->ops->count_login_failure(st, "usr_1", "x", 2, 1000), 0);
        ASSERT_EQ(st->ops->is_login_locked(st, "usr_1", "x", 1000), i == 2);
        ASSERT_NOT_NULL(st->ops->find_user(st, "usr_1"));
        st->ops->destroy(st);
    }
    (void)remove(path);
}
#endif

/* ========================================================================= */
/*  Main                                                                     */
/* ========================================================================= */

int main(void) {
    fprintf(stderr, "\n=== forgo_auth_store tests ===\n\n");

    /* Clients */
    RUN(store_add_find_client);
    RUN(store_find_nonexistent_client);
    RUN(store_add_duplicate_client);
    RUN(store_remove_client);
    RUN(store_remove_nonexistent_client);
    RUN(store_list_clients);
    RUN(store_list_clients_limited);
    RUN(store_list_empty);
    RUN(store_client_full_fields);

    /* Auth codes */
    RUN(store_insert_find_auth_code);
    RUN(store_find_nonexistent_auth_code);

    /* Device codes */
    RUN(store_insert_find_device_code);
    RUN(store_find_device_by_user_code);
    RUN(store_find_nonexistent_device_code);

    /* Sessions */
    RUN(store_insert_find_session);
    RUN(store_revoke_session);
    RUN(store_revoke_nonexistent_session);
    RUN(store_find_nonexistent_session);

    /* Token revocation */
    RUN(store_add_check_revoked_token);
    RUN(store_not_revoked_token);
    RUN(store_multiple_revoked_tokens);

    /* Lifecycle */
    RUN(store_create_destroy);
    RUN(store_multiple_operations);

    /* Users */
    RUN(store_user_insert_find);
    RUN(store_user_find_by_username);
    RUN(store_user_find_by_email_hash);
    RUN(store_user_new_status_values);
    RUN(store_user_recovery_fields);
    RUN(store_user_email_verified_field);
    RUN(store_user_list);
    RUN(store_user_remove);

    /* Paginated list queries */
    RUN(store_list_users_q_basic);
    RUN(store_list_users_q_offset_limit);
    RUN(store_list_users_q_sort);
    RUN(store_list_users_q_search);
    RUN(store_list_users_q_status_filter);
    RUN(store_list_users_q_combined);

    /* User sessions */
    RUN(store_user_session_insert_find);
    RUN(store_user_session_revoke);
    RUN(store_user_session_revoke_for_user);
    RUN(store_user_totp_last_step);
    RUN(store_user_session_list_method_filter);
    RUN(store_user_session_ip_user_agent);

    /* Invites */
    RUN(store_invite_insert_find);
    RUN(store_invite_list);

    /* Reserved usernames */
    RUN(store_reserved_username_add_find);
    RUN(store_reserved_username_remove);

    /* Blocked usernames */
    RUN(store_blocked_username_add_find);

    /* Audit events */
    RUN(store_audit_insert_list);
    RUN(store_audit_newest_first);
    RUN(store_audit_prefix_filter);
    RUN(store_audit_time_filter);
    RUN(store_audit_severity_filter);
    RUN(store_audit_count);
    RUN(store_audit_list_limit);

    /* Domains */
    RUN(store_domain_insert_find);
    RUN(store_domain_list);
    RUN(store_domain_remove);

    /* User roles */
    RUN(store_user_role_add_list);
    RUN(store_roles_go_with_the_domain_version_that_drops_them);
    RUN(store_user_role_duplicate);
    RUN(store_user_role_remove);
    RUN(store_session_is_consumed_once);
    RUN(store_invite_adds_one_user_or_stays);
    RUN(store_reservation_goes_with_the_invite_that_brought_it);
    RUN(store_one_name_one_invite);
    RUN(store_recovery_code_ends_all_logins_once);
    RUN(store_lists_take_filters_as_they_are);
    RUN(store_domain_with_the_longest_names_can_be_read);
    RUN(store_auth_code_keeps_its_user_and_is_consumed_once);
    RUN(store_device_code_is_consumed_once_and_only_when_approved);
    RUN(store_email_code_is_used_once);
    RUN(store_removed_client_hides_no_other);
    RUN(store_failed_logins_lock_a_place_for_longer_each_time);
    RUN(store_ending_a_users_logins_ends_those_about_to_begin);
    RUN(store_totp_setup_is_one_step);
    RUN(store_user_changes_leave_the_rest_alone);
    RUN(store_sessions_are_revoked_by_family_and_user);
    RUN(store_removing_a_user_takes_what_is_theirs);
    RUN(store_audit_filter_takes_any_number_of_prefixes);
    RUN(store_works_again_after_a_disconnect);
    RUN(store_recovery_code_is_used_once);
    RUN(store_session_keeps_its_pending_totp);
    RUN(store_duplicates_are_refused);
    RUN(store_versions_lose_no_change);
    RUN(store_removing_a_domain_takes_what_is_in_it);
    RUN(store_settings);
    RUN(store_verified_address_has_one_owner);
    RUN(store_purge_takes_only_what_expired);
#if defined(TEST_STORE_SQLITE) || defined(TEST_STORE_POSTGRES)
    RUN(store_older_schema_is_updated);
    RUN(store_starts_with_an_address_verified_twice);
#if defined(TEST_STORE_POSTGRES)
    RUN(store_postgres_waits_only_for_a_moment);
#endif
    RUN(store_says_when_it_failed);
#endif
#if defined(TEST_STORE_SQLITE)
    RUN(store_sqlite_old_database_is_updated);
#endif

    return test_summary();
}
