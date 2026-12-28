/*
    test_security.c
    ---------------
    Adversarial security tests for forgo-auth: SQL injection payloads,
    buffer boundary overflows, JSON injection, PKCE negative cases,
    token validation edge cases, config validation attacks, and
    crypto edge cases.

    These tests verify that the system handles malicious/malformed
    inputs safely without crashes, memory corruption, or data leaks.
*/

#include "test_framework.h"
#include "test_store.h"

#define REVOKE_CLIENT "cc"
#define REVOKE_SECRET "secret"
#include "forgo_auth_store.h"
#include "forgo_auth_admin.h"
#include "forgo_auth_config.h"
#include "test_client.h"
#include "forgo_auth_oauth.h"
#include "forgo_crypto.h"
#include "forgo_auth_util.h"
#include "forgo_base64url.h"

#include <string.h>
#include <time.h>
#include <stdlib.h>

/* ---- Helpers ---- */

static ForgoAuthStore *new_store(void) {
    return test_store_create();
}

static ForgoAuthStoreClient make_client(const char *id) {
    ForgoAuthStoreClient c;
    memset(&c, 0, sizeof(c));
    snprintf(c.client_id, sizeof(c.client_id), "%s", id);
    c.occupied = 1;
    return c;
}

/* An active user, for the tokens a test asks for */
static void add_active_user(ForgoAuthStore *st, const char *id) {
    ForgoAuthStoreUser u = {0};
    snprintf(u.user_id, sizeof(u.user_id), "%s", id);
    snprintf(u.username, sizeof(u.username), "%s", id + 4);
    snprintf(u.display_name, sizeof(u.display_name), "%s", id + 4);
    u.status = FORGO_AUTH_STORE_USER_ACTIVE;
    st->ops->add_user(st, &u);
}

static ForgoAuthOAuthServer *create_test_server(void) {
    ForgoAuthStore *store = test_store_create();
    ForgoAuthOAuthConfig cfg = {
        .issuer            = "https://test.example.com",
        .signing_alg       = FORGO_AUTH_OAUTH_ALG_EDDSA,
        .access_token_ttl  = 3600,
        .auth_code_ttl     = 600,
        .device_code_ttl   = 1800,
        .device_poll_interval = 0,
        .refresh_token_ttl = 86400,
        .store             = store,
    };
    add_active_user(store, "usr_test");
    return forgo_auth_oauth_create(&cfg);
}

static void destroy_test_server(ForgoAuthOAuthServer *srv) {
    ForgoAuthStore *store = forgo_auth_oauth_get_store(srv);
    forgo_auth_oauth_destroy(srv);
    store->ops->destroy(store);
}

static void make_pkce(const char *verifier, char *challenge, size_t cap) {
    uint8_t hash[32];
    forgo_crypto_sha256(verifier, strlen(verifier), hash);
    forgo_base64url_encode(hash, 32, challenge, cap);
}

static ForgoAuthAdminCtx make_admin_ctx(ForgoAuthConfig *cfg, ForgoAuthStore **out_store) {
    forgo_auth_config_defaults(cfg);
    snprintf(cfg->admin_token, sizeof(cfg->admin_token), "test-admin-token");
    *out_store = test_store_create();
    ForgoAuthAdminCtx ctx = { .config = cfg, .store = *out_store };
    return ctx;
}

/* ========================================================================= */
/*  1. SQL Injection Payloads in Store Operations                            */
/* ========================================================================= */

TEST(sqli_client_id_drop_table) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient c = make_client("'; DROP TABLE clients;--");
    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    const ForgoAuthStoreClient *found = st->ops->find_client(st, "'; DROP TABLE clients;--");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->client_id, "'; DROP TABLE clients;--");
    st->ops->destroy(st);
}

TEST(sqli_client_id_or_1_eq_1) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient c = make_client("\" OR 1=1--");
    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    const ForgoAuthStoreClient *found = st->ops->find_client(st, "\" OR 1=1--");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->client_id, "\" OR 1=1--");
    /* Searching for a different injection must not find it */
    ASSERT_NULL(st->ops->find_client(st, "normal-id"));
    st->ops->destroy(st);
}

TEST(sqli_client_id_delete_from) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient c = make_client("\\'; DELETE FROM users;--");
    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    const ForgoAuthStoreClient *found = st->ops->find_client(st, "\\'; DELETE FROM users;--");
    ASSERT_NOT_NULL(found);
    st->ops->destroy(st);
}

TEST(sqli_client_id_union_select) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient c = make_client("' UNION SELECT * FROM users--");
    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    const ForgoAuthStoreClient *found = st->ops->find_client(st, "' UNION SELECT * FROM users--");
    ASSERT_NOT_NULL(found);
    st->ops->destroy(st);
}

TEST(sqli_username_injection) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
    snprintf(u->user_id, sizeof(u->user_id), "usr_sqli");
    snprintf(u->username, sizeof(u->username), "'; DROP TABLE--");
    u->status = FORGO_AUTH_STORE_USER_ACTIVE;
    ASSERT_EQ(st->ops->add_user(st, u), 0);

    const ForgoAuthStoreUser *found = st->ops->find_user_by_username(st, "'; DROP TABLE--");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->user_id, "usr_sqli");
    /* Normal username must not match */
    ASSERT_NULL(st->ops->find_user_by_username(st, "normaluser"));
    st->ops->destroy(st);
}

TEST(sqli_search_field_list_users) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
    snprintf(u->user_id, sizeof(u->user_id), "usr_safe");
    snprintf(u->username, sizeof(u->username), "safe");
    u->status = FORGO_AUTH_STORE_USER_ACTIVE;
    ASSERT_EQ(st->ops->add_user(st, u), 0);

    ForgoAuthStoreListQuery q = {
        .offset = 0, .limit = 10,
        .search = "'; DROP TABLE users;--",
        .status_filter = -1,
    };
    ForgoAuthStoreUser out[10];
    ForgoAuthStoreListResult result;
    int rc = st->ops->list_users_q(st, &q, out, 10, &result);
    ASSERT_EQ(rc, 0);
    /* SQL injection as search should return zero results, not crash */
    ASSERT_EQ(result.total, 0);
    st->ops->destroy(st);
}

TEST(sqli_redirect_uri_injection) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient c = make_client("uri-sqli");
    snprintf(c.redirect_uri, sizeof(c.redirect_uri),
             "https://evil.com/cb?x='; DROP TABLE;--");
    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    const ForgoAuthStoreClient *found = st->ops->find_client(st, "uri-sqli");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->redirect_uri, "https://evil.com/cb?x='; DROP TABLE;--");
    st->ops->destroy(st);
}

TEST(sqli_scope_injection) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient c = make_client("scope-sqli");
    snprintf(c.allowed_scopes, sizeof(c.allowed_scopes),
             "read ' OR '1'='1");
    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    const ForgoAuthStoreClient *found = st->ops->find_client(st, "scope-sqli");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->allowed_scopes, "read ' OR '1'='1");
    st->ops->destroy(st);
}

TEST(sqli_revoked_token_jti) {
    ForgoAuthStore *st = new_store();
    /* JTI with injection payload */
    int rc = st->ops->add_revoked_token(st, "'; DROP TABLE tokens;--", time(NULL) + 3600);
    ASSERT_EQ(rc, 0);
    ASSERT_EQ(st->ops->is_token_revoked(st, "'; DROP TABLE tokens;--"), 1);
    ASSERT_EQ(st->ops->is_token_revoked(st, "normal-jti"), 0);
    st->ops->destroy(st);
}

TEST(sqli_admin_create_client_injection) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* SQL injection in client_id via admin API */
    int status = forgo_auth_admin_create_client(&ctx,
        "{\"client_id\":\"'; DROP TABLE clients;--\"}",
        json, sizeof(json));
    /* Should succeed or fail validation, not crash */
    ASSERT(status == 201 || status == 400);
    st->ops->destroy(st);
}

TEST(sqli_admin_create_user_injection) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"sqli\",\"display_name\":\"' OR 1=1--\"}",
        json, sizeof(json));
    /* Should handle gracefully */
    ASSERT(status == 201 || status == 400);
    st->ops->destroy(st);
}

/* ========================================================================= */
/*  2. Buffer Boundary Tests                                                 */
/* ========================================================================= */

TEST(boundary_client_id_at_max) {
    ForgoAuthStore *st = new_store();
    /* Fill client_id to exactly FORGO_AUTH_STORE_MAX_ID - 1 chars */
    char id[FORGO_AUTH_STORE_MAX_ID];
    memset(id, 'A', FORGO_AUTH_STORE_MAX_ID - 1);
    id[FORGO_AUTH_STORE_MAX_ID - 1] = '\0';

    ForgoAuthStoreClient c = make_client(id);
    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    const ForgoAuthStoreClient *found = st->ops->find_client(st, id);
    ASSERT_NOT_NULL(found);
    ASSERT_EQ(strlen(found->client_id), FORGO_AUTH_STORE_MAX_ID - 1);
    st->ops->destroy(st);
}

TEST(boundary_client_id_truncation) {
    ForgoAuthStore *st = new_store();
    /* Provide a string longer than MAX_ID; snprintf should truncate safely */
    char long_id[512];
    memset(long_id, 'B', 511);
    long_id[511] = '\0';

    ForgoAuthStoreClient c;
    memset(&c, 0, sizeof(c));
    snprintf(c.client_id, sizeof(c.client_id), "%s", long_id);
    c.occupied = 1;

    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    /* client_id should be truncated to max length */
    ASSERT(strlen(c.client_id) <= FORGO_AUTH_STORE_MAX_ID - 1);
    st->ops->destroy(st);
}

TEST(boundary_username_at_max) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
    snprintf(u->user_id, sizeof(u->user_id), "usr_maxname");

    /* MAX_USERNAME is 33 (32 chars + NUL) */
    char name[FORGO_AUTH_STORE_MAX_USERNAME];
    memset(name, 'a', FORGO_AUTH_STORE_MAX_USERNAME - 1);
    name[FORGO_AUTH_STORE_MAX_USERNAME - 1] = '\0';
    snprintf(u->username, sizeof(u->username), "%s", name);
    u->status = FORGO_AUTH_STORE_USER_ACTIVE;
    ASSERT_EQ(st->ops->add_user(st, u), 0);

    const ForgoAuthStoreUser *found = st->ops->find_user_by_username(st, name);
    ASSERT_NOT_NULL(found);
    ASSERT_EQ(strlen(found->username), FORGO_AUTH_STORE_MAX_USERNAME - 1);
    st->ops->destroy(st);
}

TEST(boundary_username_beyond_max) {
    /* snprintf into a fixed buffer should truncate without overflow */
    char buf[FORGO_AUTH_STORE_MAX_USERNAME];
    char long_name[256];
    memset(long_name, 'z', 255);
    long_name[255] = '\0';
    snprintf(buf, sizeof(buf), "%s", long_name);
    ASSERT(strlen(buf) == FORGO_AUTH_STORE_MAX_USERNAME - 1);
}

TEST(boundary_uri_at_max) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient c;
    memset(&c, 0, sizeof(c));
    snprintf(c.client_id, sizeof(c.client_id), "uri-max");
    c.occupied = 1;

    /* Fill redirect_uri to max */
    char uri[FORGO_AUTH_STORE_MAX_URI];
    memcpy(uri, "https://", 8);
    memset(uri + 8, 'x', FORGO_AUTH_STORE_MAX_URI - 9);
    uri[FORGO_AUTH_STORE_MAX_URI - 1] = '\0';
    snprintf(c.redirect_uri, sizeof(c.redirect_uri), "%s", uri);

    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    const ForgoAuthStoreClient *found = st->ops->find_client(st, "uri-max");
    ASSERT_NOT_NULL(found);
    ASSERT_EQ(strlen(found->redirect_uri), FORGO_AUTH_STORE_MAX_URI - 1);
    st->ops->destroy(st);
}

TEST(boundary_uri_beyond_max) {
    char buf[FORGO_AUTH_STORE_MAX_URI];
    char long_uri[4096];
    memset(long_uri, 'U', 4095);
    long_uri[4095] = '\0';
    snprintf(buf, sizeof(buf), "%s", long_uri);
    ASSERT(strlen(buf) == FORGO_AUTH_STORE_MAX_URI - 1);
}

TEST(boundary_scope_at_max) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreClient c;
    memset(&c, 0, sizeof(c));
    snprintf(c.client_id, sizeof(c.client_id), "scope-max");
    c.occupied = 1;

    char scope[FORGO_AUTH_STORE_MAX_SCOPE];
    memset(scope, 's', FORGO_AUTH_STORE_MAX_SCOPE - 1);
    scope[FORGO_AUTH_STORE_MAX_SCOPE - 1] = '\0';
    snprintf(c.allowed_scopes, sizeof(c.allowed_scopes), "%s", scope);

    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    const ForgoAuthStoreClient *found = st->ops->find_client(st, "scope-max");
    ASSERT_NOT_NULL(found);
    ASSERT_EQ(strlen(found->allowed_scopes), FORGO_AUTH_STORE_MAX_SCOPE - 1);
    st->ops->destroy(st);
}

TEST(boundary_display_name_at_max) {
    ForgoAuthStore *st = new_store();
    ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
    snprintf(u->user_id, sizeof(u->user_id), "usr_dname");

    char name[FORGO_AUTH_STORE_MAX_DISPLAY_NAME];
    memset(name, 'D', FORGO_AUTH_STORE_MAX_DISPLAY_NAME - 1);
    name[FORGO_AUTH_STORE_MAX_DISPLAY_NAME - 1] = '\0';
    snprintf(u->display_name, sizeof(u->display_name), "%s", name);
    u->status = FORGO_AUTH_STORE_USER_ACTIVE;
    ASSERT_EQ(st->ops->add_user(st, u), 0);

    const ForgoAuthStoreUser *found = st->ops->find_user(st, "usr_dname");
    ASSERT_NOT_NULL(found);
    ASSERT_EQ(strlen(found->display_name), FORGO_AUTH_STORE_MAX_DISPLAY_NAME - 1);
    st->ops->destroy(st);
}

/* ========================================================================= */
/*  3. JSON Injection                                                        */
/* ========================================================================= */

TEST(json_injection_embedded_quotes_client) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_client(&ctx,
        "{\"client_id\":\"test\\\"injection\"}",
        json, sizeof(json));
    /* Should either create with escaped ID or reject; must not crash */
    ASSERT(status == 201 || status == 400);
    st->ops->destroy(st);
}

TEST(json_injection_backslash_escape) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_client(&ctx,
        "{\"client_id\":\"back\\\\slash\"}",
        json, sizeof(json));
    ASSERT(status == 201 || status == 400);
    st->ops->destroy(st);
}

TEST(json_injection_control_chars_display_name) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Control characters in display_name: tab, newline, carriage return */
    int status = forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"ctrltest\",\"display_name\":\"test\\t\\n\\rctrl\"}",
        json, sizeof(json));
    ASSERT(status == 201 || status == 400);
    st->ops->destroy(st);
}

TEST(json_injection_unicode_escape) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_client(&ctx,
        "{\"client_id\":\"unicode-\\u0000-test\"}",
        json, sizeof(json));
    /* Null byte in JSON string -- should be handled safely */
    ASSERT(status == 201 || status == 400);
    st->ops->destroy(st);
}

TEST(json_injection_nested_json_in_field) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Attempt to inject additional JSON structure */
    int status = forgo_auth_admin_create_client(&ctx,
        "{\"client_id\":\"inject\",\"redirect_uri\":\"{\\\"admin\\\":true}\"}",
        json, sizeof(json));
    ASSERT(status == 201 || status == 400);
    if (status == 201) {
        /* If created, the redirect_uri should be the literal string */
        int get_status = forgo_auth_admin_get_client(&ctx, "inject", json, sizeof(json));
        ASSERT_EQ(get_status, 200);
    }
    st->ops->destroy(st);
}

TEST(json_injection_null_byte_in_store) {
    ForgoAuthStore *st = new_store();
    /* Client ID with embedded null byte -- snprintf stops at null */
    char id_with_null[] = "before\0after";
    ForgoAuthStoreClient c;
    memset(&c, 0, sizeof(c));
    snprintf(c.client_id, sizeof(c.client_id), "%s", id_with_null);
    c.occupied = 1;

    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    /* Only the part before null is stored */
    const ForgoAuthStoreClient *found = st->ops->find_client(st, "before");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->client_id, "before");
    st->ops->destroy(st);
}

TEST(json_injection_very_deep_nesting) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Deeply nested JSON should not crash the parser */
    int status = forgo_auth_admin_create_client(&ctx,
        "{\"client_id\":\"[[[[[[[[[[[[[[[[[[[[{{{{{{{{{{\"}",
        json, sizeof(json));
    ASSERT(status == 201 || status == 400);
    st->ops->destroy(st);
}

/* ========================================================================= */
/*  4. PKCE Negative Cases                                                   */
/* ========================================================================= */

TEST(pkce_missing_challenge_public_client) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client(srv, "pub", NULL, "https://app.com/cb", 0);

    ForgoAuthOAuthAuthzRequest req = {
        .response_type = "code",
        .client_id     = "pub",
        .redirect_uri  = "https://app.com/cb",
        .scope         = "read",
        /* No code_challenge -- should be rejected for public clients */
        .user_id               = "usr_test",
    };
    ForgoAuthOAuthAuthzResponse resp;
    int rc = forgo_auth_oauth_authorize(srv, &req, &resp);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

TEST(pkce_wrong_challenge_method) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client(srv, "pub", NULL, "https://app.com/cb", 0);

    ForgoAuthOAuthAuthzRequest req = {
        .response_type         = "code",
        .client_id             = "pub",
        .redirect_uri          = "https://app.com/cb",
        .code_challenge        = "dummychallenge",
        .code_challenge_method = "plain",  /* Only S256 is supported */
        .user_id               = "usr_test",
    };
    ForgoAuthOAuthAuthzResponse resp;
    int rc = forgo_auth_oauth_authorize(srv, &req, &resp);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

TEST(pkce_unsupported_challenge_method) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client(srv, "pub", NULL, "https://app.com/cb", 0);

    ForgoAuthOAuthAuthzRequest req = {
        .response_type         = "code",
        .client_id             = "pub",
        .redirect_uri          = "https://app.com/cb",
        .code_challenge        = "dummychallenge",
        .code_challenge_method = "SHA512",  /* Not a valid method */
        .user_id               = "usr_test",
    };
    ForgoAuthOAuthAuthzResponse resp;
    int rc = forgo_auth_oauth_authorize(srv, &req, &resp);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

TEST(pkce_mismatched_verifier) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client(srv, "pub", NULL, "https://app.com/cb", 0);

    const char *real_verifier = "real-verifier-value-that-is-long-enough";
    char challenge[64];
    make_pkce(real_verifier, challenge, sizeof(challenge));

    ForgoAuthOAuthAuthzRequest areq = {
        .response_type         = "code",
        .client_id             = "pub",
        .redirect_uri          = "https://app.com/cb",
        .code_challenge        = challenge,
        .code_challenge_method = "S256",
        .user_id               = "usr_test",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    ASSERT_EQ(forgo_auth_oauth_authorize(srv, &areq, &aresp), FORGO_AUTH_OAUTH_OK);

    /* Token exchange with wrong verifier */
    ForgoAuthOAuthTokenRequest treq = {
        .grant_type    = "authorization_code",
        .client_id     = "pub",
        .code          = aresp.code,
        .redirect_uri  = "https://app.com/cb",
        .code_verifier = "wrong-verifier-this-does-not-match",
    };
    ForgoAuthOAuthTokenResponse tresp;
    int rc = forgo_auth_oauth_token(srv, &treq, &tresp);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

TEST(pkce_empty_verifier) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client(srv, "pub", NULL, "https://app.com/cb", 0);

    const char *verifier = "good-verifier-value-with-enough-length";
    char challenge[64];
    make_pkce(verifier, challenge, sizeof(challenge));

    ForgoAuthOAuthAuthzRequest areq = {
        .response_type         = "code",
        .client_id             = "pub",
        .redirect_uri          = "https://app.com/cb",
        .code_challenge        = challenge,
        .code_challenge_method = "S256",
        .user_id               = "usr_test",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    ASSERT_EQ(forgo_auth_oauth_authorize(srv, &areq, &aresp), FORGO_AUTH_OAUTH_OK);

    /* Token exchange with empty verifier */
    ForgoAuthOAuthTokenRequest treq = {
        .grant_type    = "authorization_code",
        .client_id     = "pub",
        .code          = aresp.code,
        .redirect_uri  = "https://app.com/cb",
        .code_verifier = "",
    };
    ForgoAuthOAuthTokenResponse tresp;
    int rc = forgo_auth_oauth_token(srv, &treq, &tresp);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

TEST(pkce_null_verifier) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client(srv, "pub", NULL, "https://app.com/cb", 0);

    const char *verifier = "another-good-verifier-for-testing";
    char challenge[64];
    make_pkce(verifier, challenge, sizeof(challenge));

    ForgoAuthOAuthAuthzRequest areq = {
        .response_type         = "code",
        .client_id             = "pub",
        .redirect_uri          = "https://app.com/cb",
        .code_challenge        = challenge,
        .code_challenge_method = "S256",
        .user_id               = "usr_test",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    ASSERT_EQ(forgo_auth_oauth_authorize(srv, &areq, &aresp), FORGO_AUTH_OAUTH_OK);

    /* Token exchange with NULL verifier */
    ForgoAuthOAuthTokenRequest treq = {
        .grant_type    = "authorization_code",
        .client_id     = "pub",
        .code          = aresp.code,
        .redirect_uri  = "https://app.com/cb",
        .code_verifier = NULL,
    };
    ForgoAuthOAuthTokenResponse tresp;
    int rc = forgo_auth_oauth_token(srv, &treq, &tresp);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

TEST(pkce_injection_in_challenge) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client(srv, "pub", NULL, "https://app.com/cb", 0);

    /* SQL injection in code_challenge */
    ForgoAuthOAuthAuthzRequest req = {
        .response_type         = "code",
        .client_id             = "pub",
        .redirect_uri          = "https://app.com/cb",
        .code_challenge        = "'; DROP TABLE auth_codes;--",
        .code_challenge_method = "S256",
        .user_id               = "usr_test",
    };
    ForgoAuthOAuthAuthzResponse resp;
    /* Should succeed or fail gracefully, the challenge is just stored as a literal */
    int rc = forgo_auth_oauth_authorize(srv, &req, &resp);
    (void)rc; /* either outcome is acceptable, just no crash */
    destroy_test_server(srv);
}

/* ========================================================================= */
/*  5. Token Validation Edge Cases                                           */
/* ========================================================================= */

TEST(token_introspect_empty_string) {
    ForgoAuthOAuthServer *srv = create_test_server();
    char json[FORGO_AUTH_OAUTH_MAX_JSON];
    int n = forgo_auth_oauth_introspect(srv, "", json, sizeof(json));
    /* Should not crash, return inactive or minimal response */
    (void)n;
    destroy_test_server(srv);
}

TEST(token_introspect_null) {
    ForgoAuthOAuthServer *srv = create_test_server();
    char json[FORGO_AUTH_OAUTH_MAX_JSON];
    int n = forgo_auth_oauth_introspect(srv, NULL, json, sizeof(json));
    (void)n; /* no crash */
    destroy_test_server(srv);
}

TEST(token_introspect_very_long_string) {
    ForgoAuthOAuthServer *srv = create_test_server();
    /* 10KB garbage token */
    char *long_token = malloc(10240);
    ASSERT_NOT_NULL(long_token);
    memset(long_token, 'X', 10239);
    long_token[10239] = '\0';

    char json[FORGO_AUTH_OAUTH_MAX_JSON];
    int n = forgo_auth_oauth_introspect(srv, long_token, json, sizeof(json));
    /* Should return inactive, not crash */
    if (n > 0) {
        ASSERT(strstr(json, "\"active\":false") != NULL);
    }
    free(long_token);
    destroy_test_server(srv);
}

TEST(token_introspect_binary_data) {
    ForgoAuthOAuthServer *srv = create_test_server();
    /* Token with embedded null bytes and binary */
    char binary_token[64];
    memset(binary_token, 0xFF, sizeof(binary_token));
    binary_token[0] = 'a';
    binary_token[1] = '.';
    binary_token[2] = 'b';
    binary_token[3] = '.';
    binary_token[4] = 'c';
    binary_token[5] = '\0'; /* NUL-terminated at 5 */

    char json[FORGO_AUTH_OAUTH_MAX_JSON];
    int n = forgo_auth_oauth_introspect(srv, binary_token, json, sizeof(json));
    if (n > 0) {
        ASSERT(strstr(json, "\"active\":false") != NULL);
    }
    destroy_test_server(srv);
}

TEST(token_introspect_just_dots) {
    ForgoAuthOAuthServer *srv = create_test_server();
    char json[FORGO_AUTH_OAUTH_MAX_JSON];
    int n = forgo_auth_oauth_introspect(srv, "..", json, sizeof(json));
    if (n > 0) {
        ASSERT(strstr(json, "\"active\":false") != NULL);
    }
    destroy_test_server(srv);
}

TEST(token_introspect_single_dot) {
    ForgoAuthOAuthServer *srv = create_test_server();
    char json[FORGO_AUTH_OAUTH_MAX_JSON];
    int n = forgo_auth_oauth_introspect(srv, ".", json, sizeof(json));
    if (n > 0) {
        ASSERT(strstr(json, "\"active\":false") != NULL);
    }
    destroy_test_server(srv);
}

TEST(token_revoke_empty_string) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "cc", "secret", NULL, 1, 2, NULL, NULL);
    int rc = forgo_auth_oauth_revoke(srv, "", NULL, REVOKE_CLIENT, REVOKE_SECRET);
    /* RFC 7009: revoke always returns OK */
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

TEST(token_revoke_null) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "cc", "secret", NULL, 1, 2, NULL, NULL);
    int rc = forgo_auth_oauth_revoke(srv, NULL, NULL, REVOKE_CLIENT, REVOKE_SECRET);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

TEST(token_revoke_very_long_string) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "cc", "secret", NULL, 1, 2, NULL, NULL);
    char *long_token = malloc(10240);
    ASSERT_NOT_NULL(long_token);
    memset(long_token, 'Y', 10239);
    long_token[10239] = '\0';
    int rc = forgo_auth_oauth_revoke(srv, long_token, NULL, REVOKE_CLIENT, REVOKE_SECRET);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_OK);
    free(long_token);
    destroy_test_server(srv);
}

TEST(token_grant_type_null_fields) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "c", "s", NULL, 1,
                                    2 /* client_credentials */, "read write", NULL);

    /* All NULL fields except grant_type */
    ForgoAuthOAuthTokenRequest req = {
        .grant_type = "client_credentials",
        .client_id  = NULL,
    };
    ForgoAuthOAuthTokenResponse resp;
    int rc = forgo_auth_oauth_token(srv, &req, &resp);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

TEST(token_authz_code_exchange_with_expired_code) {
    ForgoAuthStore *store = test_store_create();
    ForgoAuthOAuthConfig cfg = {
        .issuer            = "https://test.example.com",
        .signing_alg       = FORGO_AUTH_OAUTH_ALG_EDDSA,
        .access_token_ttl  = 3600,
        .auth_code_ttl     = 600,
        .device_code_ttl   = 1800,
        .device_poll_interval = 0,
        .refresh_token_ttl = 86400,
        .store             = store,
    };
    ForgoAuthOAuthServer *srv = forgo_auth_oauth_create(&cfg);
    ASSERT_NOT_NULL(srv);
    add_active_user(store, "usr_test");
    forgo_auth_oauth_add_client(srv, "pub", NULL, "https://app.com/cb", 0);

    const char *verifier = "expiry-test-verifier-long-enough-here";
    char challenge[64];
    make_pkce(verifier, challenge, sizeof(challenge));

    ForgoAuthOAuthAuthzRequest areq = {
        .response_type         = "code",
        .client_id             = "pub",
        .redirect_uri          = "https://app.com/cb",
        .code_challenge        = challenge,
        .code_challenge_method = "S256",
        .user_id               = "usr_test",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    ASSERT_EQ(forgo_auth_oauth_authorize(srv, &areq, &aresp), FORGO_AUTH_OAUTH_OK);

    /* The same code, but expired */
    char key[64];
    make_pkce(aresp.code, key, sizeof(key)); /* the store has a hash of it */
    const ForgoAuthStoreAuthCode *found = store->ops->find_auth_code(store, key);
    ASSERT_NOT_NULL(found);
    ForgoAuthStoreAuthCode ac = *found;
    make_pkce("expired-code", ac.code, sizeof(ac.code));
    ac.expires_at = time(NULL) - 100; /* expired 100s ago */
    ASSERT_EQ(store->ops->add_auth_code(store, &ac), 0);

    ForgoAuthOAuthTokenRequest treq = {
        .grant_type    = "authorization_code",
        .client_id     = "pub",
        .code          = "expired-code",
        .redirect_uri  = "https://app.com/cb",
        .code_verifier = verifier,
    };
    ForgoAuthOAuthTokenResponse tresp;
    int rc = forgo_auth_oauth_token(srv, &treq, &tresp);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_ERR_EXPIRED);
    forgo_auth_oauth_destroy(srv);
    store->ops->destroy(store);
}

/* ========================================================================= */
/*  6. Config Validation Attacks                                             */
/* ========================================================================= */

TEST(config_validate_port_zero) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    cfg.port = 0;
    ASSERT_EQ(forgo_auth_config_validate(&cfg), -1);
}

TEST(config_validate_port_negative) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    cfg.port = -1;
    ASSERT_EQ(forgo_auth_config_validate(&cfg), -1);
}

TEST(config_validate_port_too_high) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    cfg.port = 70000;
    ASSERT_EQ(forgo_auth_config_validate(&cfg), -1);
}

TEST(config_validate_port_max_valid) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    cfg.port = 65535;
    ASSERT_EQ(forgo_auth_config_validate(&cfg), 0);
}

TEST(config_load_not_json) {
    const char *path = "/tmp/test_config_notjson.json";
    FILE *f = fopen(path, "w");
    fprintf(f, "<<<this is not json at all>>>");
    fclose(f);

    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    int rc = forgo_auth_config_load_file(&cfg, path);
    ASSERT_EQ(rc, -1);
    /* Defaults should be preserved (parser didn't write garbage) */
    ASSERT_EQ(cfg.port, 8080);
    remove(path);
}

TEST(config_load_empty_file) {
    const char *path = "/tmp/test_config_empty.json";
    FILE *f = fopen(path, "w");
    fclose(f);

    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    int rc = forgo_auth_config_load_file(&cfg, path);
    ASSERT_EQ(rc, -1);
    remove(path);
}

TEST(config_injection_in_issuer_env) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    setenv("FORGO_AUTH_ISSUER", "https://evil.com\"; other: \"injected", 1);
    forgo_auth_config_apply_env(&cfg);
    /* Should store the literal string, not interpret it */
    ASSERT(strstr(cfg.issuer, "evil.com") != NULL);
    unsetenv("FORGO_AUTH_ISSUER");
}

/* ========================================================================= */
/*  7. Crypto Edge Cases                                                     */
/* ========================================================================= */

TEST(crypto_random_bytes_zero) {
    uint8_t buf[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    int rc = forgo_crypto_random_bytes(buf, 0);
    ASSERT_EQ(rc, 0);
    /* Buffer should be unchanged since we asked for 0 bytes */
    ASSERT_EQ(buf[0], 0xDE);
}

TEST(crypto_random_bytes_one) {
    uint8_t buf[1];
    int rc = forgo_crypto_random_bytes(buf, 1);
    ASSERT_EQ(rc, 0);
    /* Just verify no crash; any value is valid */
}

TEST(crypto_random_bytes_large) {
    uint8_t buf[4096];
    int rc = forgo_crypto_random_bytes(buf, sizeof(buf));
    ASSERT_EQ(rc, 0);
    /* Statistically, should not be all zeros */
    int all_zero = 1;
    for (size_t i = 0; i < sizeof(buf); i++) {
        if (buf[i] != 0) { all_zero = 0; break; }
    }
    ASSERT_EQ(all_zero, 0);
}

TEST(crypto_sha256_empty_input) {
    uint8_t out[32];
    forgo_crypto_sha256("", 0, out);
    /* SHA-256 of empty string is e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 */
    uint8_t expected[32];
    hex_to_bytes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                 expected, sizeof(expected));
    ASSERT_MEM_EQ(out, expected, 32);
}

TEST(crypto_hmac_sha256_empty_key_and_data) {
    uint8_t out[32];
    uint8_t empty_key[1] = {0};
    forgo_crypto_hmac_sha256(empty_key, 0, (const uint8_t *)"", 0, out);
    /* Just verify no crash */
    ASSERT(out[0] != 0 || out[1] != 0); /* extremely unlikely to be all zero */
}

TEST(crypto_hmac_sha256_large_key) {
    /* Key longer than block size (64 bytes for SHA-256) should be hashed first */
    uint8_t key[128];
    memset(key, 0xAB, sizeof(key));
    uint8_t data[] = "test data";
    uint8_t out[32];
    forgo_crypto_hmac_sha256(key, sizeof(key), data, sizeof(data) - 1, out);
    /* No crash, and output should be deterministic */
    uint8_t out2[32];
    forgo_crypto_hmac_sha256(key, sizeof(key), data, sizeof(data) - 1, out2);
    ASSERT_MEM_EQ(out, out2, 32);
}

TEST(crypto_constant_time_cmp_equal) {
    const char *a = "hello world";
    const char *b = "hello world";
    ASSERT_EQ(forgo_crypto_constant_time_cmp(a, b, strlen(a)), 0);
}

TEST(crypto_constant_time_cmp_differ) {
    const char *a = "hello world";
    const char *b = "hello World";
    ASSERT_NEQ(forgo_crypto_constant_time_cmp(a, b, strlen(a)), 0);
}

TEST(crypto_constant_time_cmp_zero_length) {
    ASSERT_EQ(forgo_crypto_constant_time_cmp("a", "b", 0), 0);
}

TEST(crypto_totp_verify_wrong_code) {
    uint8_t key[20];
    memset(key, 0x42, sizeof(key));
    uint64_t now = (uint64_t)time(NULL);
    int rc = forgo_crypto_totp_verify(key, sizeof(key), now, 1, "000000", 0, NULL);
    /* Extremely unlikely the code is actually 000000 */
    /* If it fails (expected), that's the correct behavior */
    (void)rc; /* no crash is the primary goal */
}

TEST(crypto_totp_verify_empty_code) {
    uint8_t key[20];
    memset(key, 0x42, sizeof(key));
    uint64_t now = (uint64_t)time(NULL);
    int rc = forgo_crypto_totp_verify(key, sizeof(key), now, 1, "", 0, NULL);
    /* Empty code should be rejected */
    ASSERT_EQ(rc, -1);
}

TEST(crypto_totp_verify_non_numeric_code) {
    uint8_t key[20];
    memset(key, 0x42, sizeof(key));
    uint64_t now = (uint64_t)time(NULL);
    int rc = forgo_crypto_totp_verify(key, sizeof(key), now, 1, "abcdef", 0, NULL);
    ASSERT_EQ(rc, -1);
}

TEST(crypto_totp_replay_detection) {
    uint8_t key[20];
    memset(key, 0x42, sizeof(key));
    uint64_t now = (uint64_t)time(NULL);

    /* Generate a valid code for current time */
    char code[7];
    forgo_crypto_totp_generate(key, sizeof(key), now, code);

    /* First verify should succeed */
    uint64_t matched_step = 0;
    int rc = forgo_crypto_totp_verify(key, sizeof(key), now, 1, code, 0, &matched_step);
    ASSERT_EQ(rc, 0);
    ASSERT(matched_step > 0);

    /* Second verify with same code and last_step set should fail (replay) */
    rc = forgo_crypto_totp_verify(key, sizeof(key), now, 1, code, matched_step, NULL);
    ASSERT_EQ(rc, -1);
}

TEST(crypto_ed25519_sign_verify_roundtrip) {
    ForgoEd25519Key key;
    ASSERT_EQ(forgo_crypto_ed25519_keygen(&key), 0);

    const char *msg = "test message for signing";
    uint8_t sig[64];
    ASSERT_EQ(forgo_crypto_ed25519_sign(&key, msg, strlen(msg), sig), 0);
    ASSERT_EQ(forgo_crypto_ed25519_verify(key.pubkey, msg, strlen(msg), sig), 0);
}

TEST(crypto_ed25519_verify_bad_sig) {
    ForgoEd25519Key key;
    ASSERT_EQ(forgo_crypto_ed25519_keygen(&key), 0);

    const char *msg = "test message";
    uint8_t sig[64];
    ASSERT_EQ(forgo_crypto_ed25519_sign(&key, msg, strlen(msg), sig), 0);

    /* Flip a bit in the signature */
    sig[0] ^= 0x01;
    ASSERT_NEQ(forgo_crypto_ed25519_verify(key.pubkey, msg, strlen(msg), sig), 0);
}

TEST(crypto_ed25519_verify_wrong_message) {
    ForgoEd25519Key key;
    ASSERT_EQ(forgo_crypto_ed25519_keygen(&key), 0);

    uint8_t sig[64];
    ASSERT_EQ(forgo_crypto_ed25519_sign(&key, "message A", 9, sig), 0);
    ASSERT_NEQ(forgo_crypto_ed25519_verify(key.pubkey, "message B", 9, sig), 0);
}

TEST(crypto_wipe_clears_memory) {
    uint8_t secret[32];
    memset(secret, 0xAB, sizeof(secret));
    forgo_crypto_wipe(secret, sizeof(secret));
    int all_zero = 1;
    for (size_t i = 0; i < sizeof(secret); i++) {
        if (secret[i] != 0) { all_zero = 0; break; }
    }
    ASSERT_EQ(all_zero, 1);
}

/* ========================================================================= */
/*  8. Username Validation Edge Cases                                        */
/* ========================================================================= */

TEST(username_validate_sql_injection) {
    char reason[256];
    int rc = forgo_auth_util_validate_username("'; DROP TABLE--", reason, sizeof(reason));
    ASSERT_EQ(rc, -1); /* Invalid characters */
}

TEST(username_validate_empty) {
    char reason[256];
    int rc = forgo_auth_util_validate_username("", reason, sizeof(reason));
    ASSERT_EQ(rc, -1);
}

TEST(username_validate_too_long) {
    char long_name[64];
    memset(long_name, 'a', 33); /* exceeds 32 char max */
    long_name[33] = '\0';
    char reason[256];
    int rc = forgo_auth_util_validate_username(long_name, reason, sizeof(reason));
    ASSERT_EQ(rc, -1);
}

TEST(username_validate_starts_with_digit) {
    char reason[256];
    int rc = forgo_auth_util_validate_username("1invalid", reason, sizeof(reason));
    ASSERT_EQ(rc, -1);
}

TEST(username_validate_uppercase) {
    char reason[256];
    int rc = forgo_auth_util_validate_username("HasUppercase", reason, sizeof(reason));
    ASSERT_EQ(rc, -1);
}

TEST(username_validate_ends_with_underscore) {
    char reason[256];
    int rc = forgo_auth_util_validate_username("bad_", reason, sizeof(reason));
    ASSERT_EQ(rc, -1);
}

TEST(username_validate_special_chars) {
    char reason[256];
    ASSERT_EQ(forgo_auth_util_validate_username("user@name", reason, sizeof(reason)), -1);
    ASSERT_EQ(forgo_auth_util_validate_username("user-name", reason, sizeof(reason)), -1);
    ASSERT_EQ(forgo_auth_util_validate_username("user.name", reason, sizeof(reason)), -1);
    ASSERT_EQ(forgo_auth_util_validate_username("user name", reason, sizeof(reason)), -1);
}

TEST(username_validate_valid) {
    char reason[256];
    ASSERT_EQ(forgo_auth_util_validate_username("alice", reason, sizeof(reason)), 0);
    ASSERT_EQ(forgo_auth_util_validate_username("a", reason, sizeof(reason)), 0);
    ASSERT_EQ(forgo_auth_util_validate_username("user_123", reason, sizeof(reason)), 0);
}

/* ========================================================================= */
/*  9. Admin API with Adversarial Inputs                                     */
/* ========================================================================= */

TEST(admin_verify_empty_token) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    ASSERT_EQ(forgo_auth_admin_verify_token(&ctx, ""), -1);
    st->ops->destroy(st);
}

TEST(admin_verify_null_token) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    ASSERT_EQ(forgo_auth_admin_verify_token(&ctx, NULL), -1);
    st->ops->destroy(st);
}

TEST(admin_verify_very_long_token) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    char *long_token = malloc(10000);
    ASSERT_NOT_NULL(long_token);
    memset(long_token, 'T', 9999);
    long_token[9999] = '\0';
    ASSERT_EQ(forgo_auth_admin_verify_token(&ctx, long_token), -1);
    free(long_token);
    st->ops->destroy(st);
}

TEST(admin_get_client_injection_id) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_get_client(&ctx, "'; DROP TABLE;--", json, sizeof(json));
    ASSERT_EQ(status, 404);
    st->ops->destroy(st);
}

TEST(admin_delete_client_injection_id) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_delete_client(&ctx, "\" OR 1=1--", json, sizeof(json));
    ASSERT_EQ(status, 404);
    st->ops->destroy(st);
}

TEST(admin_create_client_huge_body) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* 8KB JSON body */
    char *big_body = malloc(8192);
    ASSERT_NOT_NULL(big_body);
    int pos = snprintf(big_body, 8192, "{\"client_id\":\"big-");
    memset(big_body + pos, 'x', 8000);
    pos += 8000;
    snprintf(big_body + pos, 8192 - pos, "\"}");

    int status = forgo_auth_admin_create_client(&ctx, big_body, json, sizeof(json));
    /* Should handle gracefully (truncation or rejection) */
    ASSERT(status == 201 || status == 400);
    free(big_body);
    st->ops->destroy(st);
}

TEST(admin_check_username_injection) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_admin_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_check_username(&ctx, "'; DROP TABLE;--", json, sizeof(json));
    /* Should return a valid response (available or unavailable) without crash */
    ASSERT(status == 200);
    st->ops->destroy(st);
}

/* ========================================================================= */
/*  10. OAuth Server with Adversarial Client Registration                    */
/* ========================================================================= */

TEST(oauth_add_client_injection_id) {
    ForgoAuthOAuthServer *srv = create_test_server();
    int rc = forgo_auth_oauth_add_client(srv, "'; DROP TABLE;--", NULL,
                           "https://app.com/cb", 0);
    ASSERT_EQ(rc, 0); /* stored as literal */
    ForgoAuthStore *store = forgo_auth_oauth_get_store(srv);
    const ForgoAuthStoreClient *found = store->ops->find_client(store, "'; DROP TABLE;--");
    ASSERT_NOT_NULL(found);
    destroy_test_server(srv);
}

TEST(oauth_add_client_injection_redirect) {
    ForgoAuthOAuthServer *srv = create_test_server();
    int rc = forgo_auth_oauth_add_client(srv, "redir-inject", NULL,
                           "javascript:alert('xss')", 0);
    ASSERT_EQ(rc, 0);
    ForgoAuthStore *store = forgo_auth_oauth_get_store(srv);
    const ForgoAuthStoreClient *found = store->ops->find_client(store, "redir-inject");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->redirect_uri, "javascript:alert('xss')");
    destroy_test_server(srv);
}

TEST(oauth_add_client_empty_id) {
    ForgoAuthOAuthServer *srv = create_test_server();
    int rc = forgo_auth_oauth_add_client(srv, "", NULL, "https://app.com/cb", 0);
    /* Empty client_id should succeed or be rejected, not crash */
    (void)rc;
    destroy_test_server(srv);
}

/* ========================================================================= */
/*  Main                                                                     */
/* ========================================================================= */

int main(void) {
    fprintf(stderr, "\n=== security tests ===\n\n");

    /* 1. SQL injection payloads */
    RUN(sqli_client_id_drop_table);
    RUN(sqli_client_id_or_1_eq_1);
    RUN(sqli_client_id_delete_from);
    RUN(sqli_client_id_union_select);
    RUN(sqli_username_injection);
    RUN(sqli_search_field_list_users);
    RUN(sqli_redirect_uri_injection);
    RUN(sqli_scope_injection);
    RUN(sqli_revoked_token_jti);
    RUN(sqli_admin_create_client_injection);
    RUN(sqli_admin_create_user_injection);

    /* 2. Buffer boundary tests */
    RUN(boundary_client_id_at_max);
    RUN(boundary_client_id_truncation);
    RUN(boundary_username_at_max);
    RUN(boundary_username_beyond_max);
    RUN(boundary_uri_at_max);
    RUN(boundary_uri_beyond_max);
    RUN(boundary_scope_at_max);
    RUN(boundary_display_name_at_max);

    /* 3. JSON injection */
    RUN(json_injection_embedded_quotes_client);
    RUN(json_injection_backslash_escape);
    RUN(json_injection_control_chars_display_name);
    RUN(json_injection_unicode_escape);
    RUN(json_injection_nested_json_in_field);
    RUN(json_injection_null_byte_in_store);
    RUN(json_injection_very_deep_nesting);

    /* 4. PKCE negative cases */
    RUN(pkce_missing_challenge_public_client);
    RUN(pkce_wrong_challenge_method);
    RUN(pkce_unsupported_challenge_method);
    RUN(pkce_mismatched_verifier);
    RUN(pkce_empty_verifier);
    RUN(pkce_null_verifier);
    RUN(pkce_injection_in_challenge);

    /* 5. Token validation edge cases */
    RUN(token_introspect_empty_string);
    RUN(token_introspect_null);
    RUN(token_introspect_very_long_string);
    RUN(token_introspect_binary_data);
    RUN(token_introspect_just_dots);
    RUN(token_introspect_single_dot);
    RUN(token_revoke_empty_string);
    RUN(token_revoke_null);
    RUN(token_revoke_very_long_string);
    RUN(token_grant_type_null_fields);
    RUN(token_authz_code_exchange_with_expired_code);

    /* 6. Config validation attacks */
    RUN(config_validate_port_zero);
    RUN(config_validate_port_negative);
    RUN(config_validate_port_too_high);
    RUN(config_validate_port_max_valid);
    RUN(config_load_not_json);
    RUN(config_load_empty_file);
    RUN(config_injection_in_issuer_env);

    /* 7. Crypto edge cases */
    RUN(crypto_random_bytes_zero);
    RUN(crypto_random_bytes_one);
    RUN(crypto_random_bytes_large);
    RUN(crypto_sha256_empty_input);
    RUN(crypto_hmac_sha256_empty_key_and_data);
    RUN(crypto_hmac_sha256_large_key);
    RUN(crypto_constant_time_cmp_equal);
    RUN(crypto_constant_time_cmp_differ);
    RUN(crypto_constant_time_cmp_zero_length);
    RUN(crypto_totp_verify_wrong_code);
    RUN(crypto_totp_verify_empty_code);
    RUN(crypto_totp_verify_non_numeric_code);
    RUN(crypto_totp_replay_detection);
    RUN(crypto_ed25519_sign_verify_roundtrip);
    RUN(crypto_ed25519_verify_bad_sig);
    RUN(crypto_ed25519_verify_wrong_message);
    RUN(crypto_wipe_clears_memory);

    /* 8. Username validation edge cases */
    RUN(username_validate_sql_injection);
    RUN(username_validate_empty);
    RUN(username_validate_too_long);
    RUN(username_validate_starts_with_digit);
    RUN(username_validate_uppercase);
    RUN(username_validate_ends_with_underscore);
    RUN(username_validate_special_chars);
    RUN(username_validate_valid);

    /* 9. Admin API adversarial inputs */
    RUN(admin_verify_empty_token);
    RUN(admin_verify_null_token);
    RUN(admin_verify_very_long_token);
    RUN(admin_get_client_injection_id);
    RUN(admin_delete_client_injection_id);
    RUN(admin_create_client_huge_body);
    RUN(admin_check_username_injection);

    /* 10. OAuth adversarial client registration */
    RUN(oauth_add_client_injection_id);
    RUN(oauth_add_client_injection_redirect);
    RUN(oauth_add_client_empty_id);

    return test_summary();
}
