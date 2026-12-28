/*
    test_forgo_auth_oauth.c
    ------------
    Unit tests for forgo_auth_oauth: server lifecycle, client registration,
    all grant types, token revocation, introspection, JWKS, discovery.

    Tests exercise the public forgo_auth_oauth_* API without any HTTP layer, validating
    OAuth 2.0 spec compliance for:
    - RFC 6749 (OAuth 2.0 Framework)
    - RFC 7636 (PKCE)
    - RFC 7009 (Token Revocation)
    - RFC 7662 (Token Introspection)
    - RFC 8628 (Device Authorization Grant)
    - RFC 8414 (Server Metadata)
*/

#include "test_framework.h"
#include "test_store.h"

#define REVOKE_CLIENT "cc"
#define REVOKE_SECRET "secret"
#include "test_client.h"
#include "forgo_auth_oauth.h"
#include "forgo_auth_store.h"
#include "forgo_crypto.h"
#include "forgo_auth_util.h"
#include "forgo_base64url.h"
#include "forgo_json.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---- Helpers ---- */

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

/* Generate a valid PKCE challenge from a verifier */
static void put_in_domain(ForgoAuthStore *st, const char *client_id, const char *domain_id) {
    ForgoAuthStoreClient c = *st->ops->find_client(st, client_id);
    snprintf(c.domain_id, sizeof(c.domain_id), "%s", domain_id);
    st->ops->put_client(st, &c);
}

static void add_role(ForgoAuthStoreDomain *d, const char *name, const char *scopes) {
    ForgoAuthStoreRole *r = &d->roles[d->num_roles++];
    snprintf(r->name, sizeof(r->name), "%s", name);
    snprintf(r->scopes, sizeof(r->scopes), "%s", scopes);
}

static void make_pkce(const char *verifier, char *challenge, size_t cap) {
    uint8_t hash[32];
    forgo_crypto_sha256(verifier, strlen(verifier), hash);
    forgo_base64url_encode(hash, 32, challenge, cap);
}

/* ========================================================================= */
/*  Server Lifecycle                                                         */
/* ========================================================================= */

TEST(oauth_create_destroy) {
    ForgoAuthOAuthServer *srv = create_test_server();
    ASSERT_NOT_NULL(srv);
    destroy_test_server(srv);
}

/* Note: forgo_auth_oauth_create(NULL) is undefined behavior — the function
   requires a valid ForgoAuthOAuthConfig pointer. No test for that case. */

TEST(oauth_create_default_store) {
    ForgoAuthOAuthConfig cfg = {
        .issuer = "https://test.example.com",
        .signing_alg = FORGO_AUTH_OAUTH_ALG_EDDSA,
        .access_token_ttl = 3600,
        .auth_code_ttl = 600,
        .store = NULL, /* should auto-create */
    };
    ForgoAuthOAuthServer *srv = forgo_auth_oauth_create(&cfg);
    ASSERT_NOT_NULL(srv);
    forgo_auth_oauth_destroy(srv); /* destroys internal store */
}

/* ========================================================================= */
/*  Client Registration                                                      */
/* ========================================================================= */

TEST(oauth_add_public_client) {
    ForgoAuthOAuthServer *srv = create_test_server();
    int rc = forgo_auth_oauth_add_client(srv, "pub-client", NULL,
                           "https://app.example.com/cb", 0);
    ASSERT_EQ(rc, 0);
    destroy_test_server(srv);
}

TEST(oauth_add_confidential_client) {
    ForgoAuthOAuthServer *srv = create_test_server();
    int rc = forgo_auth_oauth_add_client_ext(srv, "conf-client", "secret123", NULL, 1,
                                    2 /* client_credentials */, "read write", NULL);
    ASSERT_EQ(rc, 0);
    destroy_test_server(srv);
}

TEST(oauth_add_duplicate_client) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client(srv, "dup", NULL, "https://x.com/cb", 0);
    int rc = forgo_auth_oauth_add_client(srv, "dup", NULL, "https://x.com/cb", 0);
    ASSERT_NEQ(rc, 0); /* duplicate */
    destroy_test_server(srv);
}

TEST(oauth_remove_client) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client(srv, "temp", NULL, "https://x.com/cb", 0);
    ASSERT_EQ(forgo_auth_oauth_remove_client(srv, "temp"), 0);
    ASSERT_NEQ(forgo_auth_oauth_remove_client(srv, "temp"), 0); /* already removed */
    destroy_test_server(srv);
}

TEST(oauth_add_client_ext) {
    ForgoAuthOAuthServer *srv = create_test_server();
    int rc = forgo_auth_oauth_add_client_ext(srv, "ext-client", "secret",
                                "https://app.com/cb", 1,
                                3, /* auth_code + client_creds */
                                "read write",
                                "admin");
    ASSERT_EQ(rc, 0);
    destroy_test_server(srv);
}

/* ========================================================================= */
/*  Client Credentials Grant (RFC 6749 Section 4.4)                          */
/* ========================================================================= */

TEST(oauth_client_credentials_success) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "cc-client", "mysecret", NULL, 1,
                                    2 /* client_credentials */, "read write", NULL);

    ForgoAuthOAuthTokenRequest req = {
        .grant_type    = "client_credentials",
        .client_id     = "cc-client",
        .client_secret = "mysecret",
        .scope         = "read",
    };
    ForgoAuthOAuthTokenResponse resp;
    int rc = forgo_auth_oauth_token(srv, &req, &resp);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_OK);
    ASSERT(resp.access_token[0] != '\0');
    ASSERT_STR_EQ(resp.token_type, "Bearer");
    ASSERT_EQ(resp.expires_in, 3600);

    destroy_test_server(srv);
}

TEST(oauth_client_credentials_bad_secret) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "cc-client", "correct", NULL, 1,
                                    2 /* client_credentials */, "read write", NULL);

    ForgoAuthOAuthTokenRequest req = {
        .grant_type    = "client_credentials",
        .client_id     = "cc-client",
        .client_secret = "wrong",
    };
    ForgoAuthOAuthTokenResponse resp;
    int rc = forgo_auth_oauth_token(srv, &req, &resp);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);
    ASSERT(resp.error[0] != '\0');

    destroy_test_server(srv);
}

TEST(oauth_client_credentials_unknown_client) {
    ForgoAuthOAuthServer *srv = create_test_server();

    ForgoAuthOAuthTokenRequest req = {
        .grant_type    = "client_credentials",
        .client_id     = "unknown",
        .client_secret = "whatever",
    };
    ForgoAuthOAuthTokenResponse resp;
    int rc = forgo_auth_oauth_token(srv, &req, &resp);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT);

    destroy_test_server(srv);
}

TEST(oauth_client_credentials_no_secret) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "cc-client", "secret", NULL, 1,
                                    2 /* client_credentials */, "read write", NULL);

    ForgoAuthOAuthTokenRequest req = {
        .grant_type = "client_credentials",
        .client_id  = "cc-client",
        /* no secret */
    };
    ForgoAuthOAuthTokenResponse resp;
    int rc = forgo_auth_oauth_token(srv, &req, &resp);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);

    destroy_test_server(srv);
}

/* ========================================================================= */
/*  Authorization Code + PKCE (RFC 7636)                                     */
/* ========================================================================= */

TEST(oauth_authz_code_pkce_flow) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "pkce-app", NULL,
                  "https://app.example.com/callback", 0, 1, "read", NULL);

    /* Step 1: Generate PKCE pair */
    const char *verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    char challenge[64];
    make_pkce(verifier, challenge, sizeof(challenge));

    /* Step 2: Authorization request */
    ForgoAuthOAuthAuthzRequest areq = {
        .response_type         = "code",
        .client_id             = "pkce-app",
        .redirect_uri          = "https://app.example.com/callback",
        .scope                 = "read",
        .state                 = "xyz123",
        .code_challenge        = challenge,
        .code_challenge_method = "S256",
        .user_id               = "usr_test",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    int rc = forgo_auth_oauth_authorize(srv, &areq, &aresp);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_OK);
    ASSERT(aresp.code[0] != '\0');

    /* Step 3: Token exchange */
    ForgoAuthOAuthTokenRequest treq = {
        .grant_type    = "authorization_code",
        .client_id     = "pkce-app",
        .code          = aresp.code,
        .redirect_uri  = "https://app.example.com/callback",
        .code_verifier = verifier,
    };
    ForgoAuthOAuthTokenResponse tresp;
    rc = forgo_auth_oauth_token(srv, &treq, &tresp);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_OK);
    ASSERT(tresp.access_token[0] != '\0');
    ASSERT_STR_EQ(tresp.token_type, "Bearer");

    destroy_test_server(srv);
}

TEST(oauth_authz_missing_pkce) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client(srv, "pkce-app", NULL, "https://app.com/cb", 0);

    ForgoAuthOAuthAuthzRequest areq = {
        .response_type = "code",
        .client_id     = "pkce-app",
        .redirect_uri  = "https://app.com/cb",
        /* no code_challenge */
        .user_id               = "usr_test",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    int rc = forgo_auth_oauth_authorize(srv, &areq, &aresp);
    /* Should fail: PKCE required for public clients */
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);

    destroy_test_server(srv);
}

TEST(oauth_authz_wrong_verifier) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client(srv, "pkce-app", NULL, "https://app.com/cb", 0);

    const char *verifier = "correct-verifier-value";
    char challenge[64];
    make_pkce(verifier, challenge, sizeof(challenge));

    ForgoAuthOAuthAuthzRequest areq = {
        .response_type         = "code",
        .client_id             = "pkce-app",
        .redirect_uri          = "https://app.com/cb",
        .code_challenge        = challenge,
        .code_challenge_method = "S256",
        .user_id               = "usr_test",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    ASSERT_EQ(forgo_auth_oauth_authorize(srv, &areq, &aresp), FORGO_AUTH_OAUTH_OK);

    ForgoAuthOAuthTokenRequest treq = {
        .grant_type    = "authorization_code",
        .client_id     = "pkce-app",
        .code          = aresp.code,
        .redirect_uri  = "https://app.com/cb",
        .code_verifier = "wrong-verifier-value",
    };
    ForgoAuthOAuthTokenResponse tresp;
    int rc = forgo_auth_oauth_token(srv, &treq, &tresp);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);

    destroy_test_server(srv);
}

TEST(oauth_authz_wrong_redirect_uri) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client(srv, "app", NULL, "https://app.com/cb", 0);

    ForgoAuthOAuthAuthzRequest areq = {
        .response_type         = "code",
        .client_id             = "app",
        .redirect_uri          = "https://evil.com/cb",
        .code_challenge        = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        .code_challenge_method = "S256",
        .user_id               = "usr_test",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    int rc = forgo_auth_oauth_authorize(srv, &areq, &aresp);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);

    destroy_test_server(srv);
}

TEST(oauth_authz_unknown_client) {
    ForgoAuthOAuthServer *srv = create_test_server();

    ForgoAuthOAuthAuthzRequest areq = {
        .response_type = "code",
        .client_id     = "nonexistent",
        .redirect_uri  = "https://x.com/cb",
        .code_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        .code_challenge_method = "S256",
        .user_id               = "usr_test",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    int rc = forgo_auth_oauth_authorize(srv, &areq, &aresp);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT);

    destroy_test_server(srv);
}

/* ========================================================================= */
/*  Device Authorization Grant (RFC 8628)                                    */
/* ========================================================================= */

TEST(oauth_device_flow) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "device-app", NULL, NULL, 0,
                      4, /* FORGO_AUTH_CONFIG_GRANT_DEVICE_CODE */
                      "read", NULL);

    /* Step 1: Device authorization */
    ForgoAuthOAuthDeviceRequest dreq = {
        .client_id = "device-app",
        .scope     = "read",
    };
    ForgoAuthOAuthDeviceResponse dresp;
    int rc = forgo_auth_oauth_device_authorize(srv, &dreq, &dresp);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_OK);
    ASSERT(dresp.device_code[0] != '\0');
    ASSERT(dresp.user_code[0] != '\0');
    ASSERT(dresp.expires_in > 0);
    ASSERT(dresp.interval >= 0);

    /* Step 2: Poll (should be pending) */
    ForgoAuthOAuthTokenRequest treq = {
        .grant_type  = "urn:ietf:params:oauth:grant-type:device_code",
        .client_id   = "device-app",
        .device_code = dresp.device_code,
    };
    ForgoAuthOAuthTokenResponse tresp;
    rc = forgo_auth_oauth_token(srv, &treq, &tresp);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_ERR_PENDING);

    /* Step 3: User approves */
    rc = forgo_auth_oauth_device_approve(srv, dresp.user_code, "usr_test", NULL);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_OK);

    /* Step 4: Poll again (should succeed) */
    rc = forgo_auth_oauth_token(srv, &treq, &tresp);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_OK);
    ASSERT(tresp.access_token[0] != '\0');

    destroy_test_server(srv);
}

TEST(oauth_device_unknown_client) {
    ForgoAuthOAuthServer *srv = create_test_server();

    ForgoAuthOAuthDeviceRequest dreq = {
        .client_id = "nonexistent",
        .scope     = "read",
    };
    ForgoAuthOAuthDeviceResponse dresp;
    int rc = forgo_auth_oauth_device_authorize(srv, &dreq, &dresp);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT);

    destroy_test_server(srv);
}

TEST(oauth_device_approve_bad_code) {
    ForgoAuthOAuthServer *srv = create_test_server();
    int rc = forgo_auth_oauth_device_approve(srv, "FAKE-CODE", "usr_test", NULL);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

/* ========================================================================= */
/*  Refresh Token Grant                                                      */
/* ========================================================================= */

TEST(oauth_refresh_token_from_device) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "dev-app", NULL, NULL, 0,
                      4, NULL, NULL);

    /* Get device code and approve */
    ForgoAuthOAuthDeviceRequest dreq = { .client_id = "dev-app" };
    ForgoAuthOAuthDeviceResponse dresp;
    ASSERT_EQ(forgo_auth_oauth_device_authorize(srv, &dreq, &dresp), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(forgo_auth_oauth_device_approve(srv, dresp.user_code, "usr_test", NULL), FORGO_AUTH_OAUTH_OK);

    /* Exchange for token (should include refresh_token) */
    ForgoAuthOAuthTokenRequest treq = {
        .grant_type  = "urn:ietf:params:oauth:grant-type:device_code",
        .client_id   = "dev-app",
        .device_code = dresp.device_code,
    };
    ForgoAuthOAuthTokenResponse tresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &treq, &tresp), FORGO_AUTH_OAUTH_OK);
    ASSERT(tresp.refresh_token[0] != '\0');

    /* Use refresh token to get new access token */
    ForgoAuthOAuthTokenRequest rreq = {
        .grant_type    = "refresh_token",
        .client_id     = "dev-app",
        .refresh_token = tresp.refresh_token,
    };
    ForgoAuthOAuthTokenResponse rresp;
    int rc = forgo_auth_oauth_token(srv, &rreq, &rresp);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_OK);
    ASSERT(rresp.access_token[0] != '\0');

    destroy_test_server(srv);
}

TEST(oauth_refresh_token_invalid) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client(srv, "app", NULL, "https://x.com/cb", 0);

    ForgoAuthOAuthTokenRequest req = {
        .grant_type    = "refresh_token",
        .client_id     = "app",
        .refresh_token = "totally-fake-token",
    };
    ForgoAuthOAuthTokenResponse resp;
    int rc = forgo_auth_oauth_token(srv, &req, &resp);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);

    destroy_test_server(srv);
}

TEST(oauth_refresh_rejected_for_disabled_user) {
    ForgoAuthOAuthServer *srv = create_test_server();
    ForgoAuthStore *store = forgo_auth_oauth_get_store(srv);

    forgo_auth_oauth_add_client_ext(srv, "dis-app", NULL,
                      "https://app.example.com/cb", 0,
                      1 /* authorization_code */, NULL, NULL);

    /* Create user */
    ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
    snprintf(u->user_id, sizeof(u->user_id), "usr_disabled");
    snprintf(u->username, sizeof(u->username), "disabled_user");
    u->status = FORGO_AUTH_STORE_USER_ACTIVE;
    ASSERT_EQ(store->ops->add_user(store, u), 0);

    /* Authorize with PKCE */
    const char *verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    char challenge[64];
    make_pkce(verifier, challenge, sizeof(challenge));

    ForgoAuthOAuthAuthzRequest areq = {
        .response_type         = "code",
        .client_id             = "dis-app",
        .redirect_uri          = "https://app.example.com/cb",
        .code_challenge        = challenge,
        .code_challenge_method = "S256",
        .user_id               = "usr_disabled",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    ASSERT_EQ(forgo_auth_oauth_authorize(srv, &areq, &aresp), FORGO_AUTH_OAUTH_OK);

    /* Exchange code for tokens */
    ForgoAuthOAuthTokenRequest treq = {
        .grant_type    = "authorization_code",
        .client_id     = "dis-app",
        .code          = aresp.code,
        .redirect_uri  = "https://app.example.com/cb",
        .code_verifier = verifier,
    };
    ForgoAuthOAuthTokenResponse tresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &treq, &tresp), FORGO_AUTH_OAUTH_OK);
    ASSERT(tresp.refresh_token[0] != '\0');

    /* Disable the user */
    u->status = FORGO_AUTH_STORE_USER_DISABLED;
    ASSERT_EQ(store->ops->set_user_status(store, "usr_disabled", -1, u->status), 0);

    /* Attempt refresh — should be rejected */
    ForgoAuthOAuthTokenRequest rreq = {
        .grant_type    = "refresh_token",
        .client_id     = "dis-app",
        .refresh_token = tresp.refresh_token,
    };
    ForgoAuthOAuthTokenResponse rresp;
    int rc = forgo_auth_oauth_token(srv, &rreq, &rresp);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);

    destroy_test_server(srv);
}

/* Helper: decode JWT payload and return as NUL-terminated string in buf */
static int decode_jwt_payload(const char *jwt, char *buf, size_t cap) {
    const char *dot1 = strchr(jwt, '.');
    if (!dot1) return -1;
    const char *dot2 = strchr(dot1 + 1, '.');
    if (!dot2) return -1;

    char b64[2048];
    size_t plen = (size_t)(dot2 - dot1 - 1);
    if (plen >= sizeof(b64)) return -1;
    memcpy(b64, dot1 + 1, plen);
    b64[plen] = '\0';

    uint8_t raw[2048];
    size_t n = forgo_base64url_decode(b64, raw, sizeof(raw) - 1);
    raw[n] = '\0';
    if (n >= cap) return -1;
    memcpy(buf, raw, n + 1);
    return 0;
}

TEST(oauth_refresh_preserves_user_sub) {
    ForgoAuthOAuthServer *srv = create_test_server();
    add_active_user(forgo_auth_oauth_get_store(srv), "usr_alice");
    forgo_auth_oauth_add_client_ext(srv, "my-app", NULL,
                      "https://app.example.com/cb", 0,
                      1 /* authorization_code */, NULL, NULL);

    /* Authorize with user_id */
    const char *verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    char challenge[64];
    make_pkce(verifier, challenge, sizeof(challenge));

    ForgoAuthOAuthAuthzRequest areq = {
        .response_type         = "code",
        .client_id             = "my-app",
        .redirect_uri          = "https://app.example.com/cb",
        .code_challenge        = challenge,
        .code_challenge_method = "S256",
        .user_id               = "usr_alice",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    ASSERT_EQ(forgo_auth_oauth_authorize(srv, &areq, &aresp), FORGO_AUTH_OAUTH_OK);

    /* Exchange code for tokens */
    ForgoAuthOAuthTokenRequest treq = {
        .grant_type    = "authorization_code",
        .client_id     = "my-app",
        .code          = aresp.code,
        .redirect_uri  = "https://app.example.com/cb",
        .code_verifier = verifier,
    };
    ForgoAuthOAuthTokenResponse tresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &treq, &tresp), FORGO_AUTH_OAUTH_OK);
    ASSERT(tresp.refresh_token[0] != '\0');

    /* Decode initial access token — sub should be usr_alice */
    char payload[2048];
    ASSERT_EQ(decode_jwt_payload(tresp.access_token, payload, sizeof(payload)), 0);
    ASSERT(strstr(payload, "\"sub\":\"usr_alice\"") != NULL);

    /* Refresh — sub should still be usr_alice */
    ForgoAuthOAuthTokenRequest rreq = {
        .grant_type    = "refresh_token",
        .client_id     = "my-app",
        .refresh_token = tresp.refresh_token,
    };
    ForgoAuthOAuthTokenResponse rresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &rreq, &rresp), FORGO_AUTH_OAUTH_OK);

    ASSERT_EQ(decode_jwt_payload(rresp.access_token, payload, sizeof(payload)), 0);
    ASSERT(strstr(payload, "\"sub\":\"usr_alice\"") != NULL);

    destroy_test_server(srv);
}

TEST(oauth_refresh_resolves_current_roles) {
    ForgoAuthOAuthServer *srv = create_test_server();
    ForgoAuthStore *store = forgo_auth_oauth_get_store(srv);

    /* Register client under a domain so role prefixing works */
    forgo_auth_oauth_add_client_ext(srv, "role-app", NULL,
                      "https://app.example.com/cb", 0,
                      1 /* authorization_code */, NULL, NULL);

    /* Create a domain and link client; default_role on domain */
    ForgoAuthStoreDomain domain_rec = {0}, *domain = &domain_rec;
    snprintf(domain->domain_id, sizeof(domain->domain_id), "myapp");
    snprintf(domain->display_name, sizeof(domain->display_name), "My App");
    snprintf(domain->default_role, sizeof(domain->default_role), "viewer");
    add_role(domain, "viewer", "read");
    add_role(domain, "myapp:admin", "read write");
    ASSERT_EQ(store->ops->put_domain(store, domain), 0);
    put_in_domain(store, "role-app", domain->domain_id);
    /* Flush */
    store->ops->find_domain(store, "myapp");

    /* Create user */
    ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
    snprintf(u->user_id, sizeof(u->user_id), "usr_bob");
    snprintf(u->username, sizeof(u->username), "bob");
    u->status = FORGO_AUTH_STORE_USER_ACTIVE;
    ASSERT_EQ(store->ops->add_user(store, u), 0);
    store->ops->find_user(store, "usr_bob");

    /* Authorize as usr_bob */
    const char *verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    char challenge[64];
    make_pkce(verifier, challenge, sizeof(challenge));

    ForgoAuthOAuthAuthzRequest areq = {
        .response_type         = "code",
        .client_id             = "role-app",
        .redirect_uri          = "https://app.example.com/cb",
        .code_challenge        = challenge,
        .code_challenge_method = "S256",
        .user_id               = "usr_bob",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    ASSERT_EQ(forgo_auth_oauth_authorize(srv, &areq, &aresp), FORGO_AUTH_OAUTH_OK);

    ForgoAuthOAuthTokenRequest treq = {
        .grant_type    = "authorization_code",
        .client_id     = "role-app",
        .code          = aresp.code,
        .redirect_uri  = "https://app.example.com/cb",
        .code_verifier = verifier,
    };
    ForgoAuthOAuthTokenResponse tresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &treq, &tresp), FORGO_AUTH_OAUTH_OK);

    /* Initial token has default role "viewer" but no user role yet */
    char payload[2048];
    ASSERT_EQ(decode_jwt_payload(tresp.access_token, payload, sizeof(payload)), 0);
    ASSERT(strstr(payload, "viewer") != NULL);
    ASSERT(strstr(payload, "myapp:admin") == NULL);

    /* Now add a role to the user */
    store->ops->add_user_role(store, "usr_bob", "myapp", "myapp:admin");

    /* Refresh — new role should appear */
    ForgoAuthOAuthTokenRequest rreq = {
        .grant_type    = "refresh_token",
        .client_id     = "role-app",
        .refresh_token = tresp.refresh_token,
    };
    ForgoAuthOAuthTokenResponse rresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &rreq, &rresp), FORGO_AUTH_OAUTH_OK);

    ASSERT_EQ(decode_jwt_payload(rresp.access_token, payload, sizeof(payload)), 0);
    ASSERT(strstr(payload, "myapp:admin") != NULL);
    ASSERT(strstr(payload, "viewer") != NULL);

    destroy_test_server(srv);
}

TEST(oauth_refresh_removes_revoked_roles) {
    ForgoAuthOAuthServer *srv = create_test_server();
    ForgoAuthStore *store = forgo_auth_oauth_get_store(srv);

    forgo_auth_oauth_add_client_ext(srv, "revoke-app", NULL,
                      "https://app.example.com/cb", 0,
                      1, NULL, NULL);

    /* Create domain + user + assign role */
    ForgoAuthStoreDomain domain_rec = {0}, *domain = &domain_rec;
    snprintf(domain->domain_id, sizeof(domain->domain_id), "rapp");
    add_role(domain, "rapp:editor", "read");
    ASSERT_EQ(store->ops->put_domain(store, domain), 0);
    put_in_domain(store, "revoke-app", domain->domain_id);
    store->ops->find_domain(store, "rapp");

    ForgoAuthStoreUser u_rec = {0}, *u = &u_rec;
    snprintf(u->user_id, sizeof(u->user_id), "usr_carol");
    snprintf(u->username, sizeof(u->username), "carol");
    u->status = FORGO_AUTH_STORE_USER_ACTIVE;
    ASSERT_EQ(store->ops->add_user(store, u), 0);
    store->ops->find_user(store, "usr_carol");

    store->ops->add_user_role(store, "usr_carol", "rapp", "rapp:editor");

    /* Authorize */
    const char *verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    char challenge[64];
    make_pkce(verifier, challenge, sizeof(challenge));

    ForgoAuthOAuthAuthzRequest areq = {
        .response_type         = "code",
        .client_id             = "revoke-app",
        .redirect_uri          = "https://app.example.com/cb",
        .code_challenge        = challenge,
        .code_challenge_method = "S256",
        .user_id               = "usr_carol",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    ASSERT_EQ(forgo_auth_oauth_authorize(srv, &areq, &aresp), FORGO_AUTH_OAUTH_OK);

    ForgoAuthOAuthTokenRequest treq = {
        .grant_type    = "authorization_code",
        .client_id     = "revoke-app",
        .code          = aresp.code,
        .redirect_uri  = "https://app.example.com/cb",
        .code_verifier = verifier,
    };
    ForgoAuthOAuthTokenResponse tresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &treq, &tresp), FORGO_AUTH_OAUTH_OK);

    /* Initial token should have role */
    char payload[2048];
    ASSERT_EQ(decode_jwt_payload(tresp.access_token, payload, sizeof(payload)), 0);
    ASSERT(strstr(payload, "rapp:editor") != NULL);

    /* Revoke the role */
    store->ops->remove_user_role(store, "usr_carol", "rapp", "rapp:editor");

    /* Refresh — role should be gone */
    ForgoAuthOAuthTokenRequest rreq = {
        .grant_type    = "refresh_token",
        .client_id     = "revoke-app",
        .refresh_token = tresp.refresh_token,
    };
    ForgoAuthOAuthTokenResponse rresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &rreq, &rresp), FORGO_AUTH_OAUTH_OK);

    ASSERT_EQ(decode_jwt_payload(rresp.access_token, payload, sizeof(payload)), 0);
    ASSERT(strstr(payload, "rapp:editor") == NULL);

    destroy_test_server(srv);
}

TEST(oauth_refresh_client_credentials_no_user) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "cc-app", "secret", NULL, 1,
                      2 /* client_credentials */, NULL, "service");

    /* Get token via client_credentials */
    ForgoAuthOAuthTokenRequest treq = {
        .grant_type    = "client_credentials",
        .client_id     = "cc-app",
        .client_secret = "secret",
    };
    ForgoAuthOAuthTokenResponse tresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &treq, &tresp), FORGO_AUTH_OAUTH_OK);

    /* Verify sub=client_id */
    char payload[2048];
    ASSERT_EQ(decode_jwt_payload(tresp.access_token, payload, sizeof(payload)), 0);
    ASSERT(strstr(payload, "\"sub\":\"cc-app\"") != NULL);

    /* client_credentials doesn't issue refresh tokens, so no refresh test */

    destroy_test_server(srv);
}

TEST(oauth_refresh_mints_id_token) {
    ForgoAuthOAuthServer *srv = create_test_server();
    add_active_user(forgo_auth_oauth_get_store(srv), "usr_dave");
    forgo_auth_oauth_add_client_ext(srv, "oidc-app", NULL,
                      "https://app.example.com/cb", 0,
                      1, "openid profile", NULL);

    const char *verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    char challenge[64];
    make_pkce(verifier, challenge, sizeof(challenge));

    ForgoAuthOAuthAuthzRequest areq = {
        .response_type         = "code",
        .client_id             = "oidc-app",
        .redirect_uri          = "https://app.example.com/cb",
        .scope                 = "openid profile",
        .code_challenge        = challenge,
        .code_challenge_method = "S256",
        .user_id               = "usr_dave",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    ASSERT_EQ(forgo_auth_oauth_authorize(srv, &areq, &aresp), FORGO_AUTH_OAUTH_OK);

    ForgoAuthOAuthTokenRequest treq = {
        .grant_type    = "authorization_code",
        .client_id     = "oidc-app",
        .code          = aresp.code,
        .redirect_uri  = "https://app.example.com/cb",
        .code_verifier = verifier,
    };
    ForgoAuthOAuthTokenResponse tresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &treq, &tresp), FORGO_AUTH_OAUTH_OK);
    ASSERT(tresp.id_token[0] != '\0');

    /* Refresh — should also get id_token */
    ForgoAuthOAuthTokenRequest rreq = {
        .grant_type    = "refresh_token",
        .client_id     = "oidc-app",
        .refresh_token = tresp.refresh_token,
    };
    ForgoAuthOAuthTokenResponse rresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &rreq, &rresp), FORGO_AUTH_OAUTH_OK);
    ASSERT(rresp.id_token[0] != '\0');

    /* Verify id_token has sub=usr_dave */
    char payload[2048];
    ASSERT_EQ(decode_jwt_payload(rresp.id_token, payload, sizeof(payload)), 0);
    ASSERT(strstr(payload, "\"sub\":\"usr_dave\"") != NULL);

    destroy_test_server(srv);
}

TEST(oauth_device_approve_captures_user_id) {
    ForgoAuthOAuthServer *srv = create_test_server();
    add_active_user(forgo_auth_oauth_get_store(srv), "usr_eve");
    forgo_auth_oauth_add_client_ext(srv, "dev-uid-app", NULL, NULL, 0,
                      4 /* device_code */, NULL, NULL);

    /* Get device code */
    ForgoAuthOAuthDeviceRequest dreq = { .client_id = "dev-uid-app" };
    ForgoAuthOAuthDeviceResponse dresp;
    ASSERT_EQ(forgo_auth_oauth_device_authorize(srv, &dreq, &dresp), FORGO_AUTH_OAUTH_OK);

    /* Approve with user_id */
    ASSERT_EQ(forgo_auth_oauth_device_approve(srv, dresp.user_code, "usr_eve", NULL),
              FORGO_AUTH_OAUTH_OK);

    /* Exchange for token */
    ForgoAuthOAuthTokenRequest treq = {
        .grant_type  = "urn:ietf:params:oauth:grant-type:device_code",
        .client_id   = "dev-uid-app",
        .device_code = dresp.device_code,
    };
    ForgoAuthOAuthTokenResponse tresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &treq, &tresp), FORGO_AUTH_OAUTH_OK);

    /* Verify sub=usr_eve */
    char payload[2048];
    ASSERT_EQ(decode_jwt_payload(tresp.access_token, payload, sizeof(payload)), 0);
    ASSERT(strstr(payload, "\"sub\":\"usr_eve\"") != NULL);

    /* Refresh should also preserve usr_eve */
    ForgoAuthOAuthTokenRequest rreq = {
        .grant_type    = "refresh_token",
        .client_id     = "dev-uid-app",
        .refresh_token = tresp.refresh_token,
    };
    ForgoAuthOAuthTokenResponse rresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &rreq, &rresp), FORGO_AUTH_OAUTH_OK);

    ASSERT_EQ(decode_jwt_payload(rresp.access_token, payload, sizeof(payload)), 0);
    ASSERT(strstr(payload, "\"sub\":\"usr_eve\"") != NULL);

    destroy_test_server(srv);
}

/* ========================================================================= */
/*  Token Revocation (RFC 7009)                                              */
/* ========================================================================= */

TEST(oauth_revoke_access_token) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "cc", "secret", NULL, 1,
                                    2 /* client_credentials */, "read write", NULL);

    ForgoAuthOAuthTokenRequest treq = {
        .grant_type    = "client_credentials",
        .client_id     = "cc",
        .client_secret = "secret",
    };
    ForgoAuthOAuthTokenResponse tresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &treq, &tresp), FORGO_AUTH_OAUTH_OK);

    /* Revoke it */
    int rc = forgo_auth_oauth_revoke(srv, tresp.access_token, "access_token", REVOKE_CLIENT, REVOKE_SECRET);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_OK); /* RFC 7009: always OK */

    /* Introspect: should be inactive */
    char json[FORGO_AUTH_OAUTH_MAX_JSON];
    forgo_auth_oauth_introspect(srv, tresp.access_token, json, sizeof(json));
    ASSERT(strstr(json, "\"active\":false") != NULL);

    destroy_test_server(srv);
}

TEST(oauth_revoke_unknown_token) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "cc", "secret", NULL, 1, 2, NULL, NULL);
    /* RFC 7009: revoke always returns OK even for unknown tokens */
    int rc = forgo_auth_oauth_revoke(srv, "nonexistent.token.here", NULL, REVOKE_CLIENT, REVOKE_SECRET);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

TEST(oauth_revoke_null_token) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "cc", "secret", NULL, 1, 2, NULL, NULL);
    int rc = forgo_auth_oauth_revoke(srv, NULL, NULL, REVOKE_CLIENT, REVOKE_SECRET);
    ASSERT_EQ(rc, FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

/* ========================================================================= */
/*  Token Introspection (RFC 7662)                                           */
/* ========================================================================= */

TEST(oauth_introspect_valid_token) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "cc", "secret", NULL, 1,
                                    2 /* client_credentials */, "read write", NULL);

    ForgoAuthOAuthTokenRequest treq = {
        .grant_type    = "client_credentials",
        .client_id     = "cc",
        .client_secret = "secret",
        .scope         = "read",
    };
    ForgoAuthOAuthTokenResponse tresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &treq, &tresp), FORGO_AUTH_OAUTH_OK);

    char json[FORGO_AUTH_OAUTH_MAX_JSON];
    int n = forgo_auth_oauth_introspect(srv, tresp.access_token, json, sizeof(json));
    ASSERT(n > 0);
    ASSERT(strstr(json, "\"active\":true") != NULL);
    ASSERT(strstr(json, "\"sub\":\"cc\"") != NULL);

    destroy_test_server(srv);
}

TEST(oauth_introspect_garbage_token) {
    ForgoAuthOAuthServer *srv = create_test_server();

    char json[FORGO_AUTH_OAUTH_MAX_JSON];
    int n = forgo_auth_oauth_introspect(srv, "not.a.jwt", json, sizeof(json));
    /* Should return inactive or write nothing useful */
    if (n > 0) {
        ASSERT(strstr(json, "\"active\":false") != NULL);
    }

    destroy_test_server(srv);
}

TEST(oauth_introspect_empty_token) {
    ForgoAuthOAuthServer *srv = create_test_server();
    char json[FORGO_AUTH_OAUTH_MAX_JSON];
    forgo_auth_oauth_introspect(srv, "", json, sizeof(json));
    /* Just verify no crash */
    destroy_test_server(srv);
}

/* ========================================================================= */
/*  JWKS (RFC 7517 / Ed25519 OKP)                                           */
/* ========================================================================= */

TEST(oauth_jwks_format) {
    ForgoAuthOAuthServer *srv = create_test_server();

    char buf[FORGO_AUTH_OAUTH_MAX_JSON];
    int n = forgo_auth_oauth_jwks_json(srv, buf, sizeof(buf));
    ASSERT(n > 0);
    ASSERT(strstr(buf, "\"kty\":\"OKP\"") != NULL);
    ASSERT(strstr(buf, "\"crv\":\"Ed25519\"") != NULL);
    ASSERT(strstr(buf, "\"alg\":\"EdDSA\"") != NULL);
    ASSERT(strstr(buf, "\"use\":\"sig\"") != NULL);
    ASSERT(strstr(buf, "\"kid\":\"") != NULL);
    ASSERT(strstr(buf, "\"x\":\"") != NULL);

    destroy_test_server(srv);
}

/* ========================================================================= */
/*  Discovery (RFC 8414)                                                     */
/* ========================================================================= */

TEST(oauth_discovery_format) {
    ForgoAuthOAuthServer *srv = create_test_server();

    char buf[FORGO_AUTH_OAUTH_MAX_JSON];
    int n = forgo_auth_oauth_discovery_json(srv, buf, sizeof(buf));
    ASSERT(n > 0);
    ASSERT(strstr(buf, "\"issuer\":\"https://test.example.com\"") != NULL);
    ASSERT(strstr(buf, "\"token_endpoint\"") != NULL);
    ASSERT(strstr(buf, "\"authorization_endpoint\"") != NULL);
    ASSERT(strstr(buf, "\"jwks_uri\"") != NULL);
    ASSERT(strstr(buf, "\"revocation_endpoint\"") != NULL);
    ASSERT(strstr(buf, "\"introspection_endpoint\"") != NULL);
    ASSERT(strstr(buf, "\"EdDSA\"") != NULL);
    ASSERT(strstr(buf, "\"refresh_token\"") != NULL);
    ASSERT(strstr(buf, "\"S256\"") != NULL);

    destroy_test_server(srv);
}

/* ========================================================================= */
/*  Error Strings                                                            */
/* ========================================================================= */

TEST(oauth_error_strings) {
    ASSERT_STR_EQ(forgo_auth_oauth_error_string(FORGO_AUTH_OAUTH_OK), "ok");
    ASSERT_STR_EQ(forgo_auth_oauth_error_string(FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST), "invalid_request");
    ASSERT_STR_EQ(forgo_auth_oauth_error_string(FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT), "invalid_client");
    ASSERT_STR_EQ(forgo_auth_oauth_error_string(FORGO_AUTH_OAUTH_ERR_INVALID_GRANT), "invalid_grant");
    ASSERT_STR_EQ(forgo_auth_oauth_error_string(FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED), "unauthorized_client");
    ASSERT_STR_EQ(forgo_auth_oauth_error_string(FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE), "invalid_scope");
    ASSERT_STR_EQ(forgo_auth_oauth_error_string(FORGO_AUTH_OAUTH_ERR_SLOW_DOWN), "slow_down");
    ASSERT_STR_EQ(forgo_auth_oauth_error_string(FORGO_AUTH_OAUTH_ERR_PENDING), "authorization_pending");
    ASSERT_STR_EQ(forgo_auth_oauth_error_string(FORGO_AUTH_OAUTH_ERR_EXPIRED), "expired_token");
    ASSERT_STR_EQ(forgo_auth_oauth_error_string(FORGO_AUTH_OAUTH_ERR_ACCESS_DENIED), "access_denied");
    ASSERT_STR_EQ(forgo_auth_oauth_error_string(-999), "server_error");
}

/* ========================================================================= */
/*  Invalid Grant Types                                                      */
/* ========================================================================= */

TEST(oauth_token_missing_grant_type) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "c", "s", NULL, 1,
                                    2 /* client_credentials */, "read write", NULL);

    ForgoAuthOAuthTokenRequest req = {
        .grant_type = NULL,
        .client_id  = "c",
    };
    ForgoAuthOAuthTokenResponse resp;
    int rc = forgo_auth_oauth_token(srv, &req, &resp);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);

    destroy_test_server(srv);
}

TEST(oauth_token_unknown_grant_type) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "c", "s", NULL, 1,
                                    2 /* client_credentials */, "read write", NULL);

    ForgoAuthOAuthTokenRequest req = {
        .grant_type    = "magic_beans",
        .client_id     = "c",
        .client_secret = "s",
    };
    ForgoAuthOAuthTokenResponse resp;
    int rc = forgo_auth_oauth_token(srv, &req, &resp);
    ASSERT_NEQ(rc, FORGO_AUTH_OAUTH_OK);

    destroy_test_server(srv);
}

/* ========================================================================= */
/*  JWT Structure Validation                                                 */
/* ========================================================================= */

TEST(oauth_jwt_has_three_parts) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "cc", "secret", NULL, 1,
                                    2 /* client_credentials */, "read write", NULL);

    ForgoAuthOAuthTokenRequest req = {
        .grant_type    = "client_credentials",
        .client_id     = "cc",
        .client_secret = "secret",
    };
    ForgoAuthOAuthTokenResponse resp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &req, &resp), FORGO_AUTH_OAUTH_OK);

    /* JWT must have exactly two dots: header.payload.signature */
    int dots = 0;
    for (const char *p = resp.access_token; *p; p++)
        if (*p == '.') dots++;
    ASSERT_EQ(dots, 2);

    destroy_test_server(srv);
}

TEST(oauth_jwt_header_has_eddsa) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "cc", "secret", NULL, 1,
                                    2 /* client_credentials */, "read write", NULL);

    ForgoAuthOAuthTokenRequest req = {
        .grant_type    = "client_credentials",
        .client_id     = "cc",
        .client_secret = "secret",
    };
    ForgoAuthOAuthTokenResponse resp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &req, &resp), FORGO_AUTH_OAUTH_OK);

    /* Extract and decode header */
    char header_b64[512];
    const char *dot = strchr(resp.access_token, '.');
    ASSERT_NOT_NULL(dot);
    size_t hlen = (size_t)(dot - resp.access_token);
    ASSERT(hlen < sizeof(header_b64));
    memcpy(header_b64, resp.access_token, hlen);
    header_b64[hlen] = '\0';

    uint8_t header_raw[512];
    size_t n = forgo_base64url_decode(header_b64, header_raw, sizeof(header_raw) - 1);
    header_raw[n] = '\0';

    ASSERT(strstr((char *)header_raw, "\"alg\":\"EdDSA\"") != NULL);
    ASSERT(strstr((char *)header_raw, "\"typ\":\"at+jwt\"") != NULL);

    destroy_test_server(srv);
}

/* ========================================================================= */
/*  Signing Key Rotation Tests                                               */
/* ========================================================================= */

/* Helper: mint a token with the server's current active key */
static int mint_token(ForgoAuthOAuthServer *srv, char *token_out, size_t cap) {
    forgo_auth_oauth_add_client_ext(srv, "cc", "secret", NULL, 1,
                                    2 /* client_credentials */, "read write", NULL);
    ForgoAuthOAuthTokenRequest req = {
        .grant_type    = "client_credentials",
        .client_id     = "cc",
        .client_secret = "secret",
    };
    ForgoAuthOAuthTokenResponse resp;
    int rc = forgo_auth_oauth_token(srv, &req, &resp);
    if (rc == 0)
        snprintf(token_out, cap, "%s", resp.access_token);
    return rc;
}

TEST(key_rotate_new_tokens_verify_with_old) {
    ForgoAuthOAuthServer *srv = create_test_server();

    /* Mint token with original key */
    char old_token[4096];
    ASSERT_EQ(mint_token(srv, old_token, sizeof(old_token)), 0);

    /* Rotate */
    const char *new_kid = forgo_auth_oauth_rotate_signing_key(srv);
    ASSERT_NOT_NULL(new_kid);

    /* Mint token with new key */
    char new_token[4096];
    ForgoAuthOAuthTokenRequest req = {
        .grant_type    = "client_credentials",
        .client_id     = "cc",
        .client_secret = "secret",
    };
    ForgoAuthOAuthTokenResponse resp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &req, &resp), 0);
    snprintf(new_token, sizeof(new_token), "%s", resp.access_token);

    /* Both tokens should introspect successfully */
    char json[4096];
    forgo_auth_oauth_introspect(srv, old_token, json, sizeof(json));
    ASSERT(strstr(json, "\"active\":true") != NULL);

    forgo_auth_oauth_introspect(srv, new_token, json, sizeof(json));
    ASSERT(strstr(json, "\"active\":true") != NULL);

    destroy_test_server(srv);
}

TEST(key_jwks_shows_both_during_transition) {
    ForgoAuthOAuthServer *srv = create_test_server();
    char json[8192];

    /* Before rotation: 1 key */
    forgo_auth_oauth_jwks_json(srv, json, sizeof(json));
    /* Count occurrences of "kid" */
    int count = 0;
    for (const char *p = json; (p = strstr(p, "\"kid\"")) != NULL; p++)
        count++;
    ASSERT_EQ(count, 1);

    /* Rotate */
    forgo_auth_oauth_rotate_signing_key(srv);

    /* After rotation: 2 keys */
    forgo_auth_oauth_jwks_json(srv, json, sizeof(json));
    count = 0;
    for (const char *p = json; (p = strstr(p, "\"kid\"")) != NULL; p++)
        count++;
    ASSERT_EQ(count, 2);

    destroy_test_server(srv);
}

TEST(key_jwks_after_retirement_shows_one) {
    ForgoAuthOAuthServer *srv = create_test_server();
    char json[8192];

    /* Get original KID */
    char kid_info[4096];
    forgo_auth_oauth_key_info_json(srv, kid_info, sizeof(kid_info));
    char original_kid[32];
    const char *kp = strstr(kid_info, "\"kid\":\"");
    ASSERT_NOT_NULL(kp);
    kp += 7;
    size_t ki = 0;
    while (*kp && *kp != '"' && ki < sizeof(original_kid) - 1)
        original_kid[ki++] = *kp++;
    original_kid[ki] = '\0';

    /* Rotate then retire old */
    forgo_auth_oauth_rotate_signing_key(srv);
    ASSERT_EQ(forgo_auth_oauth_retire_signing_key(srv, original_kid), 0);

    /* JWKS should show only 1 key (the new active) */
    forgo_auth_oauth_jwks_json(srv, json, sizeof(json));
    int count = 0;
    for (const char *p = json; (p = strstr(p, "\"kid\"")) != NULL; p++)
        count++;
    ASSERT_EQ(count, 1);

    destroy_test_server(srv);
}

TEST(key_auth_code_survives_rotation) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client(srv, "pub", NULL, "https://app.example.com/cb", 0);

    /* Issue auth code with PKCE before rotation */
    char challenge[64];
    make_pkce("test-verifier-12345678901234567890123456789012345", challenge, sizeof(challenge));

    ForgoAuthOAuthAuthzRequest authz = {
        .response_type = "code",
        .client_id = "pub",
        .redirect_uri = "https://app.example.com/cb",
        .scope = "openid",
        .state = "xyz",
        .code_challenge = challenge,
        .code_challenge_method = "S256",
        .user_id               = "usr_test",
    };
    ForgoAuthOAuthAuthzResponse aresp;
    ASSERT_EQ(forgo_auth_oauth_authorize(srv, &authz, &aresp), 0);

    /* Rotate key */
    forgo_auth_oauth_rotate_signing_key(srv);

    /* Exchange code for token (code was HMAC'd with old key, should still work) */
    ForgoAuthOAuthTokenRequest treq = {
        .grant_type = "authorization_code",
        .client_id = "pub",
        .code = aresp.code,
        .redirect_uri = "https://app.example.com/cb",
        .code_verifier = "test-verifier-12345678901234567890123456789012345",
    };
    ForgoAuthOAuthTokenResponse tresp;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &treq, &tresp), 0);
    ASSERT(tresp.access_token[0] != '\0');

    destroy_test_server(srv);
}

static int num_keys(ForgoAuthOAuthServer *srv) {
    ForgoAuthOAuthKey keys[FORGO_AUTH_OAUTH_MAX_KEYS];
    return forgo_auth_oauth_get_keys(srv, keys);
}

TEST(key_rotate_twice_three_keys) {
    ForgoAuthOAuthServer *srv = create_test_server();

    const char *kid1 = forgo_auth_oauth_rotate_signing_key(srv);
    ASSERT_NOT_NULL(kid1);
    const char *kid2 = forgo_auth_oauth_rotate_signing_key(srv);
    ASSERT_NOT_NULL(kid2);

    ASSERT_EQ(num_keys(srv), 3);

    destroy_test_server(srv);
}

TEST(key_rotate_at_max_capacity_fails) {
    ForgoAuthOAuthServer *srv = create_test_server();

    /* Fill to max (4 keys: 1 original + 3 rotations) */
    ASSERT_NOT_NULL(forgo_auth_oauth_rotate_signing_key(srv));
    ASSERT_NOT_NULL(forgo_auth_oauth_rotate_signing_key(srv));
    ASSERT_NOT_NULL(forgo_auth_oauth_rotate_signing_key(srv));
    ASSERT_EQ(num_keys(srv), 4);

    /* 5th rotation should fail */
    ASSERT_NULL(forgo_auth_oauth_rotate_signing_key(srv));
    /* Ring unchanged */
    ASSERT_EQ(num_keys(srv), 4);

    destroy_test_server(srv);
}

TEST(key_retired_key_token_rejected) {
    ForgoAuthOAuthServer *srv = create_test_server();

    /* Get original KID */
    char kid_info[4096];
    forgo_auth_oauth_key_info_json(srv, kid_info, sizeof(kid_info));
    char original_kid[32];
    const char *kp = strstr(kid_info, "\"kid\":\"");
    kp += 7;
    size_t ki = 0;
    while (*kp && *kp != '"' && ki < sizeof(original_kid) - 1)
        original_kid[ki++] = *kp++;
    original_kid[ki] = '\0';

    /* Mint token with original key */
    char old_token[4096];
    ASSERT_EQ(mint_token(srv, old_token, sizeof(old_token)), 0);

    /* Rotate + retire original */
    forgo_auth_oauth_rotate_signing_key(srv);
    ASSERT_EQ(forgo_auth_oauth_retire_signing_key(srv, original_kid), 0);

    /* Token signed with retired key should be rejected */
    char json[4096];
    forgo_auth_oauth_introspect(srv, old_token, json, sizeof(json));
    ASSERT(strstr(json, "\"active\":false") != NULL);

    destroy_test_server(srv);
}

TEST(key_unknown_kid_rejected) {
    ForgoAuthOAuthServer *srv = create_test_server();

    /* A garbage token with unknown KID should be rejected */
    char json[4096];
    forgo_auth_oauth_introspect(srv, "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCIsImtpZCI6InVua25vd24xMjM0NTY3OCJ9.eyJ0ZXN0Ijp0cnVlfQ.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", json, sizeof(json));
    ASSERT(strstr(json, "\"active\":false") != NULL);

    destroy_test_server(srv);
}

TEST(key_empty_kid_no_match) {
    ForgoAuthOAuthServer *srv = create_test_server();

    /* Token with empty kid */
    char json[4096];
    forgo_auth_oauth_introspect(srv, "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCIsImtpZCI6IiJ9.eyJ0ZXN0Ijp0cnVlfQ.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", json, sizeof(json));
    ASSERT(strstr(json, "\"active\":false") != NULL);

    destroy_test_server(srv);
}

TEST(key_retire_active_rejected) {
    ForgoAuthOAuthServer *srv = create_test_server();

    /* Get active KID */
    char kid_info[4096];
    forgo_auth_oauth_key_info_json(srv, kid_info, sizeof(kid_info));
    char active_kid[32];
    const char *kp = strstr(kid_info, "\"kid\":\"");
    kp += 7;
    size_t ki = 0;
    while (*kp && *kp != '"' && ki < sizeof(active_kid) - 1)
        active_kid[ki++] = *kp++;
    active_kid[ki] = '\0';

    /* Cannot retire the active key */
    ASSERT_EQ(forgo_auth_oauth_retire_signing_key(srv, active_kid), -1);

    destroy_test_server(srv);
}

TEST(key_retire_nonexistent_kid) {
    ForgoAuthOAuthServer *srv = create_test_server();
    ASSERT_EQ(forgo_auth_oauth_retire_signing_key(srv, "deadbeef12345678"), -1);
    destroy_test_server(srv);
}

TEST(key_sequential_rotations_graceful) {
    ForgoAuthOAuthServer *srv = create_test_server();

    /* Rotate twice in sequence - second should find first already demoted */
    const char *kid1 = forgo_auth_oauth_rotate_signing_key(srv);
    ASSERT_NOT_NULL(kid1);
    const char *kid2 = forgo_auth_oauth_rotate_signing_key(srv);
    ASSERT_NOT_NULL(kid2);

    /* Only the latest should be active */
    ForgoAuthOAuthKey keys[FORGO_AUTH_OAUTH_MAX_KEYS];
    ASSERT_EQ(forgo_auth_oauth_get_keys(srv, keys), 3);
    ASSERT(!keys[0].active && !keys[1].active && keys[2].active);

    /* Taken over by another server, they are the same. Without one that
       signs, or with two, they aren't taken */
    ForgoAuthOAuthServer *other = create_test_server();
    ASSERT_EQ(forgo_auth_oauth_set_keys(other, keys, 3), 0);
    char a[2048], b[2048];
    forgo_auth_oauth_jwks_json(srv, a, sizeof(a));
    forgo_auth_oauth_jwks_json(other, b, sizeof(b));
    ASSERT_STR_EQ(a, b);
    ASSERT_EQ(forgo_auth_oauth_set_keys(other, keys, 2), -1);
    keys[0].active = 1;
    ASSERT_EQ(forgo_auth_oauth_set_keys(other, keys, 3), -1);
    ASSERT_EQ(num_keys(other), 3);
    destroy_test_server(other);

    destroy_test_server(srv);
}

TEST(key_info_json_format) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_rotate_signing_key(srv);

    char json[4096];
    int n = forgo_auth_oauth_key_info_json(srv, json, sizeof(json));
    ASSERT(n > 0);
    ASSERT(strstr(json, "\"signing_keys\":[") != NULL);
    ASSERT(strstr(json, "\"active\"") != NULL);
    ASSERT(strstr(json, "\"verify_only\"") != NULL);

    destroy_test_server(srv);
}

TEST(key_kid_spoofing_rejected) {
    /* Mint token with server A, try to verify with server B (different key, same KID format) */
    ForgoAuthOAuthServer *srv_a = create_test_server();
    ForgoAuthOAuthServer *srv_b = create_test_server();

    char token_a[4096];
    ASSERT_EQ(mint_token(srv_a, token_a, sizeof(token_a)), 0);

    /* Token from A should not verify with B (different keys) */
    char json[4096];
    forgo_auth_oauth_introspect(srv_b, token_a, json, sizeof(json));
    ASSERT(strstr(json, "\"active\":false") != NULL);

    destroy_test_server(srv_a);
    destroy_test_server(srv_b);
}

/* A server that keeps auth codes in the store, with a user logged in to it */
static void server_with_login(ForgoAuthOAuthServer **out_srv,
                              ForgoAuthOAuthTokenResponse *out,
                              ForgoAuthOAuthTokenRequest *treq,
                              ForgoAuthOAuthAuthzResponse *aresp) {
    ForgoAuthOAuthConfig cfg = {
        .issuer            = "https://test.example.com",
        .signing_alg       = FORGO_AUTH_OAUTH_ALG_EDDSA,
        .access_token_ttl  = 3600,
        .auth_code_ttl     = 600,
        .device_code_ttl   = 1800,
        .refresh_token_ttl = 86400,
        .store             = test_store_create(),
    };
    ForgoAuthOAuthServer *srv = *out_srv = forgo_auth_oauth_create(&cfg);
    forgo_auth_oauth_add_client_ext(srv, "app", NULL, "https://app.example.com/cb",
                                    0, 1 | 4 | 8, "read", NULL);
    ForgoAuthStoreUser u = {0};
    snprintf(u.user_id, sizeof(u.user_id), "usr_login");
    snprintf(u.username, sizeof(u.username), "login");
    u.status = FORGO_AUTH_STORE_USER_ACTIVE;
    cfg.store->ops->add_user(cfg.store, &u);

    static const char *verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    char challenge[64];
    make_pkce(verifier, challenge, sizeof(challenge));
    ForgoAuthOAuthAuthzRequest areq = {
        .response_type         = "code",
        .client_id             = "app",
        .redirect_uri          = "https://app.example.com/cb",
        .scope                 = "openid read",
        .code_challenge        = challenge,
        .code_challenge_method = "S256",
        .user_id               = "usr_login",
    };
    ASSERT_EQ(forgo_auth_oauth_authorize(srv, &areq, aresp), FORGO_AUTH_OAUTH_OK);
    *treq = (ForgoAuthOAuthTokenRequest){
        .grant_type    = "authorization_code",
        .client_id     = "app",
        .code          = aresp->code,
        .redirect_uri  = "https://app.example.com/cb",
        .code_verifier = verifier,
    };
    ASSERT_EQ(forgo_auth_oauth_token(srv, treq, out), FORGO_AUTH_OAUTH_OK);
}

TEST(oauth_refresh_token_works_once_for_as_long_as_it_rotates) {
    ForgoAuthOAuthTokenResponse r = {0};
    ForgoAuthOAuthTokenRequest treq;
    ForgoAuthOAuthAuthzResponse aresp;
    ForgoAuthOAuthServer *srv;
    server_with_login(&srv, &r, &treq, &aresp);
    for (int i = 0; i < 4; i++) {
        char used[FORGO_AUTH_STORE_MAX_CODE];
        snprintf(used, sizeof(used), "%s", r.refresh_token);
        ForgoAuthOAuthTokenRequest rr = {
            .grant_type    = "refresh_token",
            .client_id     = "app",
            .refresh_token = used,
        };
        ASSERT_EQ(forgo_auth_oauth_token(srv, &rr, &r), FORGO_AUTH_OAUTH_OK);
        ASSERT(r.refresh_token[0] && strcmp(r.refresh_token, used) != 0);
        ASSERT_STR_EQ(r.scope, "openid read");
        char payload[2048];
        ASSERT_EQ(decode_jwt_payload(r.access_token, payload, sizeof(payload)), 0);
        ASSERT_NOT_NULL(strstr(payload, "\"sub\":\"usr_login\""));
        if (i < 3)
            continue;
        /* The old one again: refused, with nothing given out. And as somebody
           has a copy, the one after it is worth nothing either. */
        ForgoAuthOAuthTokenResponse again;
        ASSERT_EQ(forgo_auth_oauth_token(srv, &rr, &again),
                  FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
        ASSERT_STR_EQ(again.access_token, "");
        ASSERT_STR_EQ(again.refresh_token, "");
        rr.refresh_token = r.refresh_token;
        ASSERT_EQ(forgo_auth_oauth_token(srv, &rr, &again),
                  FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
    }
    destroy_test_server(srv);
}

TEST(oauth_stored_auth_code_is_the_users_and_works_once) {
    ForgoAuthOAuthTokenResponse r = {0};
    ForgoAuthOAuthTokenRequest treq;
    ForgoAuthOAuthAuthzResponse aresp;
    ForgoAuthOAuthServer *srv;
    server_with_login(&srv, &r, &treq, &aresp);
    char payload[2048];
    ASSERT_EQ(decode_jwt_payload(r.access_token, payload, sizeof(payload)), 0);
    ASSERT_NOT_NULL(strstr(payload, "\"sub\":\"usr_login\""));
    ASSERT_EQ(forgo_auth_oauth_token(srv, &treq, &r),
              FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
    destroy_test_server(srv);
}

TEST(oauth_device_code_gives_tokens_once) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "tv", NULL, NULL, 0, 4, NULL, NULL);
    ForgoAuthOAuthDeviceRequest dreq = {.client_id = "tv"};
    ForgoAuthOAuthDeviceResponse dresp;
    ASSERT_EQ(forgo_auth_oauth_device_authorize(srv, &dreq, &dresp),
              FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(forgo_auth_oauth_device_approve(srv, dresp.user_code, "usr_test", NULL),
              FORGO_AUTH_OAUTH_OK);
    ForgoAuthOAuthTokenRequest treq = {
        .grant_type  = "urn:ietf:params:oauth:grant-type:device_code",
        .client_id   = "tv",
        .device_code = dresp.device_code,
    };
    ForgoAuthOAuthTokenResponse r;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &treq, &r), FORGO_AUTH_OAUTH_OK);
    ASSERT_NEQ(forgo_auth_oauth_token(srv, &treq, &r), FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

/* ========================================================================= */
/*  Attacks                                                                  */
/* ========================================================================= */

#define APP_CB "https://app.example.com/cb"
#define VERIFIER "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
#define CHALLENGE "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
#define DEVICE_GRANT "urn:ietf:params:oauth:grant-type:device_code"
#define EXCHANGE_GRANT "urn:ietf:params:oauth:grant-type:token-exchange"
#define ACCESS_TOKEN_TYPE "urn:ietf:params:oauth:token-type:access_token"

static int authorize_as(ForgoAuthOAuthServer *srv, const char *client,
                        const char *user, ForgoAuthOAuthAuthzResponse *out) {
    ForgoAuthOAuthAuthzRequest r = {
        .response_type = "code", .client_id = client, .redirect_uri = APP_CB,
        .scope = "openid read", .state = "a b&c=d", .nonce = "n\"1",
        .code_challenge = CHALLENGE, .code_challenge_method = "S256", .user_id = user};
    return forgo_auth_oauth_authorize(srv, &r, out);
}

static int redeem(ForgoAuthOAuthServer *srv, const char *client, const char *secret,
                  const char *code, ForgoAuthOAuthTokenResponse *out) {
    ForgoAuthOAuthTokenRequest r = {
        .grant_type = "authorization_code", .client_id = client, .client_secret = secret,
        .code = code, .redirect_uri = APP_CB, .code_verifier = VERIFIER};
    return forgo_auth_oauth_token(srv, &r, out);
}

static int refresh_as(ForgoAuthOAuthServer *srv, const char *client, const char *secret,
                      const char *token, ForgoAuthOAuthTokenResponse *out) {
    ForgoAuthOAuthTokenRequest r = {.grant_type = "refresh_token", .client_id = client,
                                    .client_secret = secret, .refresh_token = token};
    return forgo_auth_oauth_token(srv, &r, out);
}

static int start_device(ForgoAuthOAuthServer *srv, const char *client, const char *secret,
                        ForgoAuthOAuthDeviceResponse *out) {
    ForgoAuthOAuthDeviceRequest r = {.client_id = client, .client_secret = secret, .scope = "read"};
    return forgo_auth_oauth_device_authorize(srv, &r, out);
}

static int poll_device(ForgoAuthOAuthServer *srv, const char *client, const char *secret,
                       const char *code, ForgoAuthOAuthTokenResponse *out) {
    ForgoAuthOAuthTokenRequest r = {.grant_type = DEVICE_GRANT, .client_id = client,
                                    .client_secret = secret, .device_code = code};
    return forgo_auth_oauth_token(srv, &r, out);
}

/* A public client and a confidential one, both for every grant they may have */
static ForgoAuthOAuthServer *attacked_server(void) {
    ForgoAuthOAuthServer *srv = create_test_server();
    forgo_auth_oauth_add_client_ext(srv, "pub", NULL, APP_CB, 0, 1 | 4, "read", NULL);
    forgo_auth_oauth_add_client_ext(srv, "conf", "s3cret", APP_CB, 1, 1 | 2 | 4 | 8, "read", NULL);
    return srv;
}

TEST(attack_challenge_adds_claims) {
    ForgoAuthOAuthServer *srv = attacked_server();
    const char *bad[] = {CHALLENGE "\",\"uid\":\"usr_victim", CHALLENGE "\",\"scp\":\"admin",
                         CHALLENGE "A", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c", "short",
                         "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c="};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        ForgoAuthOAuthAuthzRequest r = {
            .response_type = "code", .client_id = "pub", .redirect_uri = APP_CB, .scope = "read",
            .code_challenge = bad[i], .code_challenge_method = "S256", .user_id = "usr_test"};
        ForgoAuthOAuthAuthzResponse a;
        ASSERT_EQ(forgo_auth_oauth_authorize(srv, &r, &a), FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST);
        ASSERT_STR_EQ(a.redirect_to, "");
    }
    destroy_test_server(srv);
}

TEST(attack_names_add_claims) {
    ForgoAuthOAuthServer *srv = attacked_server();
    ForgoAuthStore *st = forgo_auth_oauth_get_store(srv);
    const char *evil = "x\",\"sub\":\"usr_victim\",\"aud\":\"api\",\"roles\":[\"admin\"],\"z\":\"\\";
    ASSERT_EQ(st->ops->set_user_display_name(st, "usr_test", evil), 0);
    ForgoAuthOAuthAuthzResponse a;
    ForgoAuthOAuthTokenResponse t;
    ASSERT_EQ(authorize_as(srv, "pub", "usr_test", &a), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(redeem(srv, "pub", NULL, a.code, &t), FORGO_AUTH_OAUTH_OK);
    char claims[2048], info[2048], v[512];
    ASSERT_EQ(decode_jwt_payload(t.id_token, claims, sizeof(claims)), 0);
    ASSERT(forgo_auth_oauth_userinfo(srv, t.access_token, info, sizeof(info)) > 0);
    const char *both[] = {claims, info};
    for (int i = 0; i < 2; i++) {
        ASSERT_NULL(strstr(both[i], "\"sub\":\"usr_victim\""));
        ASSERT_NULL(strstr(both[i], "\"roles\":"));
        ASSERT_EQ(forgo_json_find_string(both[i], "sub", v, sizeof(v)), 0);
        ASSERT_STR_EQ(v, "usr_test");
        ASSERT_EQ(forgo_json_find_string(both[i], "name", v, sizeof(v)), 0);
        ASSERT_STR_EQ(v, evil);
    }
    ASSERT_EQ(forgo_json_find_string(claims, "aud", v, sizeof(v)), 0);
    ASSERT_STR_EQ(v, "pub");
    ASSERT_EQ(forgo_json_find_string(claims, "nonce", v, sizeof(v)), 0);
    ASSERT_STR_EQ(v, "n\"1");
    destroy_test_server(srv);
}

TEST(attack_without_the_client_secret) {
    ForgoAuthOAuthServer *srv = attacked_server();
    const char *secrets[] = {NULL, "", "wrong"};
    ForgoAuthOAuthAuthzResponse a;
    ForgoAuthOAuthTokenResponse t, x;
    ForgoAuthOAuthDeviceResponse d;
    ASSERT_EQ(authorize_as(srv, "conf", "usr_test", &a), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(start_device(srv, "conf", "s3cret", &d), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(forgo_auth_oauth_device_approve(srv, d.user_code, "usr_test", NULL), FORGO_AUTH_OAUTH_OK);
    for (int i = 0; i < 3; i++) {
        ASSERT_EQ(redeem(srv, "conf", secrets[i], a.code, &x), FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT);
        ASSERT_EQ(poll_device(srv, "conf", secrets[i], d.device_code, &x), FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT);
        ForgoAuthOAuthDeviceResponse d2;
        ASSERT_EQ(start_device(srv, "conf", secrets[i], &d2), FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT);
    }
    /* Nor by another client, or none */
    ASSERT_EQ(redeem(srv, "pub", NULL, a.code, &x), FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
    ASSERT_EQ(redeem(srv, NULL, NULL, a.code, &x), FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT);
    ASSERT_EQ(redeem(srv, "conf", "s3cret", a.code, &t), FORGO_AUTH_OAUTH_OK);
    for (int i = 0; i < 3; i++)
        ASSERT_EQ(refresh_as(srv, "conf", secrets[i], t.refresh_token, &x), FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT);
    ASSERT_EQ(refresh_as(srv, NULL, NULL, t.refresh_token, &x), FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT);
    ASSERT_EQ(refresh_as(srv, "pub", NULL, t.refresh_token, &x), FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
    ASSERT_EQ(refresh_as(srv, "conf", "s3cret", t.refresh_token, &x), FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

TEST(attack_approval_by_nobody) {
    ForgoAuthOAuthServer *srv = attacked_server();
    ForgoAuthOAuthAuthzResponse a;
    ForgoAuthOAuthDeviceResponse d;
    ForgoAuthOAuthTokenResponse t;
    const char *nobody[] = {NULL, "", "usr_none"};
    ASSERT_EQ(start_device(srv, "conf", "s3cret", &d), FORGO_AUTH_OAUTH_OK);
    for (int i = 0; i < 3; i++) {
        ASSERT_EQ(authorize_as(srv, "pub", nobody[i], &a), FORGO_AUTH_OAUTH_ERR_ACCESS_DENIED);
        ASSERT_EQ(forgo_auth_oauth_device_approve(srv, d.user_code, nobody[i], NULL), FORGO_AUTH_OAUTH_ERR_ACCESS_DENIED);
    }
    ASSERT_EQ(poll_device(srv, "conf", "s3cret", d.device_code, &t), FORGO_AUTH_OAUTH_ERR_PENDING);
    destroy_test_server(srv);
}

TEST(attack_code_sent_elsewhere) {
    ForgoAuthOAuthServer *srv = attacked_server();
    forgo_auth_oauth_add_client_ext(srv, "tv", NULL, NULL, 0, 1 | 4, "read", NULL);
    struct { const char *client, *uri; } bad[] = {
        {"tv", APP_CB}, {"tv", ""}, {"tv", NULL}, {"pub", "https://evil.example/cb"},
        {"pub", APP_CB "/x"}, {"pub", ""}, {"pub", NULL}};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        ForgoAuthOAuthAuthzRequest r = {
            .response_type = "code", .client_id = bad[i].client, .redirect_uri = bad[i].uri,
            .code_challenge = CHALLENGE, .code_challenge_method = "S256", .user_id = "usr_test"};
        ForgoAuthOAuthAuthzResponse a;
        ASSERT_NEQ(forgo_auth_oauth_check_authorize(srv, &r, &a), FORGO_AUTH_OAUTH_OK);
        ASSERT_NEQ(forgo_auth_oauth_authorize(srv, &r, &a), FORGO_AUTH_OAUTH_OK);
        ASSERT_STR_EQ(a.redirect_to, "");
    }
    ForgoAuthOAuthAuthzResponse a;
    ASSERT_EQ(authorize_as(srv, "pub", "usr_test", &a), FORGO_AUTH_OAUTH_OK);
    ASSERT_NOT_NULL(strstr(a.redirect_to, "&state=a%20b%26c%3Dd&iss=https%3A%2F%2Ftest.example.com"));
    destroy_test_server(srv);
}

TEST(attack_by_a_user_who_is_gone) {
    /* Whoever is disabled or deleted at any point gets nothing after it */
    for (int deleted = 0; deleted < 2; deleted++) {
        ForgoAuthOAuthServer *srv = attacked_server();
        ForgoAuthStore *st = forgo_auth_oauth_get_store(srv);
        ForgoAuthOAuthAuthzResponse a1, a2;
        ForgoAuthOAuthDeviceResponse d;
        ForgoAuthOAuthTokenResponse t, x;
        ASSERT_EQ(authorize_as(srv, "conf", "usr_test", &a1), FORGO_AUTH_OAUTH_OK);
        ASSERT_EQ(authorize_as(srv, "conf", "usr_test", &a2), FORGO_AUTH_OAUTH_OK);
        ASSERT_EQ(redeem(srv, "conf", "s3cret", a1.code, &t), FORGO_AUTH_OAUTH_OK);
        ASSERT_EQ(start_device(srv, "conf", "s3cret", &d), FORGO_AUTH_OAUTH_OK);
        ASSERT_EQ(forgo_auth_oauth_device_approve(srv, d.user_code, "usr_test", NULL), FORGO_AUTH_OAUTH_OK);
        if (deleted)
            ASSERT_EQ(st->ops->remove_user(st, "usr_test"), 0);
        else
            ASSERT_EQ(st->ops->set_user_status(st, "usr_test", -1, FORGO_AUTH_STORE_USER_DISABLED), 0);
        ASSERT_EQ(refresh_as(srv, "conf", "s3cret", t.refresh_token, &x), FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
        ASSERT_EQ(redeem(srv, "conf", "s3cret", a2.code, &x), FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
        ASSERT_EQ(poll_device(srv, "conf", "s3cret", d.device_code, &x), FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
        ForgoAuthOAuthTokenRequest e = {
            .grant_type = EXCHANGE_GRANT, .client_id = "conf", .client_secret = "s3cret",
            .subject_token = t.access_token, .subject_token_type = ACCESS_TOKEN_TYPE};
        ASSERT_EQ(forgo_auth_oauth_token(srv, &e, &x), FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
        char json[2048];
        ASSERT_EQ(forgo_auth_oauth_userinfo(srv, t.access_token, json, sizeof(json)), -1);
        forgo_auth_oauth_introspect(srv, t.access_token, json, sizeof(json));
        ASSERT_STR_EQ(json, "{\"active\":false}");
        destroy_test_server(srv);
    }
}

TEST(attack_grants_and_scopes_a_client_lacks) {
    ForgoAuthOAuthServer *srv = attacked_server();
    forgo_auth_oauth_add_client_ext(srv, "web", "w", APP_CB, 1, 1, NULL, NULL);
    forgo_auth_oauth_add_client_ext(srv, "svc", "s", APP_CB, 1, 2, "read", NULL);
    ForgoAuthOAuthTokenResponse t;
    ForgoAuthOAuthDeviceResponse d;
    ForgoAuthOAuthAuthzResponse a;
    ForgoAuthOAuthTokenRequest cc = {.grant_type = "client_credentials", .client_id = "web", .client_secret = "w"};
    ASSERT_EQ(forgo_auth_oauth_token(srv, &cc, &t), FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED);
    ASSERT_EQ(start_device(srv, "web", "w", &d), FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED);
    ASSERT_EQ(authorize_as(srv, "svc", "usr_test", &a), FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED);
    ASSERT_EQ(refresh_as(srv, "svc", "s", "x", &t), FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED);
    cc.grant_type = EXCHANGE_GRANT;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &cc, &t), FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED);
    /* No scopes means none, not all */
    ASSERT_EQ(authorize_as(srv, "web", "usr_test", &a), FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE);
    ForgoAuthOAuthTokenRequest s = {.grant_type = "client_credentials", .client_id = "svc", .client_secret = "s", .scope = "read admin"};
    ASSERT_EQ(forgo_auth_oauth_token(srv, &s, &t), FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE);
    destroy_test_server(srv);
}

TEST(attack_on_revocation_and_exchange) {
    ForgoAuthOAuthServer *srv = attacked_server();
    ForgoAuthStore *st = forgo_auth_oauth_get_store(srv);
    ForgoAuthOAuthAuthzResponse a;
    ForgoAuthOAuthTokenResponse t, x;
    char json[2048];
    ASSERT_EQ(authorize_as(srv, "conf", "usr_test", &a), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(redeem(srv, "conf", "s3cret", a.code, &t), FORGO_AUTH_OAUTH_OK);
    ASSERT(t.id_token[0]);

    /* Another client can't revoke it, nor one that can't prove who it is */
    ASSERT_EQ(forgo_auth_oauth_revoke(srv, t.access_token, NULL, "pub", NULL), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(forgo_auth_oauth_revoke(srv, t.refresh_token, NULL, "pub", NULL), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(forgo_auth_oauth_revoke(srv, t.access_token, NULL, "conf", "wrong"), FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT);
    /* A forged token with the same jti revokes nothing */
    char claims[2048], b64[4096], forged[5000], jti[64];
    ASSERT_EQ(decode_jwt_payload(t.access_token, claims, sizeof(claims)), 0);
    ASSERT_EQ(forgo_json_find_string(claims, "jti", jti, sizeof(jti)), 0);
    forgo_base64url_encode((const uint8_t *)claims, strlen(claims), b64, sizeof(b64));
    snprintf(forged, sizeof(forged), "eyJhbGciOiJub25lIn0.%s.AAAA", b64);
    ASSERT_EQ(forgo_auth_oauth_revoke(srv, forged, NULL, "conf", "s3cret"), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(st->ops->is_token_revoked(st, jti), 0);
    ASSERT(forgo_auth_oauth_userinfo(srv, t.access_token, json, sizeof(json)) > 0);

    /* An id_token is no access token */
    ForgoAuthOAuthTokenRequest e = {
        .grant_type = EXCHANGE_GRANT, .client_id = "conf", .client_secret = "s3cret",
        .subject_token = t.id_token, .subject_token_type = ACCESS_TOKEN_TYPE};
    ASSERT_EQ(forgo_auth_oauth_userinfo(srv, t.id_token, json, sizeof(json)), -1);
    ASSERT_EQ(forgo_auth_oauth_token(srv, &e, &x), FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
    e.subject_token = t.access_token;
    e.audience = "https://other.example";
    ASSERT_EQ(forgo_auth_oauth_token(srv, &e, &x), FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST);
    e.audience = NULL;
    e.scope = "admin";
    ASSERT_EQ(forgo_auth_oauth_token(srv, &e, &x), FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE);
    e.scope = "read";
    ASSERT_EQ(forgo_auth_oauth_token(srv, &e, &x), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(decode_jwt_payload(x.access_token, claims, sizeof(claims)), 0);
    ASSERT_NOT_NULL(strstr(claims, "\"act\":{\"sub\":\"conf\"}"));
    /* A client in another domain can't use a token that wasn't for it */
    ForgoAuthStoreDomain dom = {0};
    snprintf(dom.domain_id, sizeof(dom.domain_id), "other");
    snprintf(dom.audience_url, sizeof(dom.audience_url), "https://other.example");
    snprintf(dom.scopes[dom.num_scopes++].name, sizeof(dom.scopes[0].name), "read");
    ASSERT_EQ(st->ops->put_domain(st, &dom), 0);
    put_in_domain(st, "conf", "other");
    ASSERT_EQ(forgo_auth_oauth_token(srv, &e, &x), FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);

    /* Revoked: gone everywhere, with the refresh tokens that came after */
    ASSERT_EQ(refresh_as(srv, "conf", "s3cret", t.refresh_token, &x), FORGO_AUTH_OAUTH_OK);
    ForgoAuthOAuthTokenResponse after = x;
    ASSERT_EQ(forgo_auth_oauth_revoke(srv, t.refresh_token, NULL, "conf", "s3cret"), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(refresh_as(srv, "conf", "s3cret", after.refresh_token, &x), FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
    ASSERT_EQ(forgo_auth_oauth_revoke(srv, t.access_token, NULL, "conf", "s3cret"), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(forgo_auth_oauth_userinfo(srv, t.access_token, json, sizeof(json)), -1);
    destroy_test_server(srv);
}

/* A login of usr_1 through "app", in the domain "shop": scope a b c, of which
   the default role gives a and the role "staff" b. The domain has no c. */
static ForgoAuthOAuthServer *shop_server(int members_only) {
    ForgoAuthOAuthServer *srv = create_test_server();
    ForgoAuthStore *st = forgo_auth_oauth_get_store(srv);
    add_active_user(st, "usr_1");
    forgo_auth_oauth_add_client_ext(srv, "app", NULL, "https://app/cb", 0, 1, "a b c", NULL);
    forgo_auth_oauth_add_client_ext(srv, "api", "s3cret", NULL, 1, 2 | 8, "a b", NULL);
    ForgoAuthStoreDomain d = {0};
    snprintf(d.domain_id, sizeof(d.domain_id), "shop");
    snprintf(d.default_role, sizeof(d.default_role), "guest");
    d.members_only = members_only;
    add_role(&d, "guest", "a c");
    add_role(&d, "staff", "b");
    snprintf(d.scopes[0].name, sizeof(d.scopes[0].name), "a");
    snprintf(d.scopes[1].name, sizeof(d.scopes[1].name), "b");
    d.num_scopes = 2;
    st->ops->put_domain(st, &d);
    put_in_domain(st, "app", "shop");
    put_in_domain(st, "api", "shop");
    return srv;
}

static int shop_login(ForgoAuthOAuthServer *srv, const char *scope, ForgoAuthOAuthTokenResponse *r) {
    const char *verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    char challenge[64];
    make_pkce(verifier, challenge, sizeof(challenge));
    ForgoAuthOAuthAuthzRequest a = {
        .response_type = "code", .client_id = "app", .redirect_uri = "https://app/cb", .scope = scope,
        .code_challenge = challenge, .code_challenge_method = "S256", .user_id = "usr_1"};
    ForgoAuthOAuthAuthzResponse code;
    int rc = forgo_auth_oauth_authorize(srv, &a, &code);
    if (rc != FORGO_AUTH_OAUTH_OK)
        return rc;
    ForgoAuthOAuthTokenRequest t = {
        .grant_type = "authorization_code", .client_id = "app", .code = code.code,
        .redirect_uri = "https://app/cb", .code_verifier = verifier};
    return forgo_auth_oauth_token(srv, &t, r);
}

TEST(roles_say_which_scopes_a_user_gets) {
    ForgoAuthOAuthServer *srv = shop_server(0);
    ForgoAuthStore *st = forgo_auth_oauth_get_store(srv);
    ForgoAuthOAuthTokenResponse r, next;
    char claims[2048];
    ASSERT_EQ(shop_login(srv, "openid a b c", &r), FORGO_AUTH_OAUTH_OK);
    ASSERT_STR_EQ(r.scope, "openid a");
    ASSERT_EQ(decode_jwt_payload(r.access_token, claims, sizeof(claims)), 0);
    ASSERT_NOT_NULL(strstr(claims, "\"scope\":\"openid a\""));
    ASSERT_NOT_NULL(strstr(claims, "\"roles\":[\"guest\"]"));
    /* Nothing was saved: only an admin gives roles */
    ForgoAuthStoreUserRole roles[2];
    ASSERT_EQ(st->ops->list_user_roles(st, "usr_1", NULL, roles, 2), 0);
    ASSERT_EQ(shop_login(srv, "b", &next), FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE);

    /* The user agreed to b only as far as it was theirs */
    ASSERT_EQ(st->ops->add_user_role(st, "usr_1", "shop", "staff"), 0);
    ASSERT_EQ(shop_login(srv, "a b", &r), FORGO_AUTH_OAUTH_OK);
    ASSERT_STR_EQ(r.scope, "a b");
    /* It ends at the next refresh, and may come back */
    ASSERT_EQ(st->ops->remove_user_role(st, "usr_1", "shop", "staff"), 0);
    ASSERT_EQ(refresh_as(srv, "app", NULL, r.refresh_token, &next), FORGO_AUTH_OAUTH_OK);
    ASSERT_STR_EQ(next.scope, "a");
    ASSERT_EQ(st->ops->add_user_role(st, "usr_1", "shop", "staff"), 0);
    ASSERT_EQ(refresh_as(srv, "app", NULL, next.refresh_token, &r), FORGO_AUTH_OAUTH_OK);
    ASSERT_STR_EQ(r.scope, "a b");

    /* Without the domain nobody knows what is allowed */
    put_in_domain(st, "app", "gone");
    ASSERT_NEQ(refresh_as(srv, "app", NULL, r.refresh_token, &next), FORGO_AUTH_OAUTH_OK);
    ASSERT_NEQ(shop_login(srv, "a", &next), FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

TEST(members_only_lets_in_members_only) {
    ForgoAuthOAuthServer *srv = shop_server(1);
    ForgoAuthStore *st = forgo_auth_oauth_get_store(srv);
    ForgoAuthOAuthTokenResponse r, next;
    ASSERT_EQ(shop_login(srv, "openid a", &r), FORGO_AUTH_OAUTH_ERR_ACCESS_DENIED);
    st->ops->add_user_role(st, "usr_1", "other", "guest");
    st->ops->add_user_role(st, "usr_1", "shop", "no-such-role");
    ASSERT_EQ(shop_login(srv, "openid a", &r), FORGO_AUTH_OAUTH_ERR_ACCESS_DENIED);
    st->ops->add_user_role(st, "usr_1", "shop", "guest");
    ASSERT_EQ(shop_login(srv, "openid a", &r), FORGO_AUTH_OAUTH_OK);
    st->ops->remove_user_role(st, "usr_1", "shop", "guest");
    ASSERT_EQ(refresh_as(srv, "app", NULL, r.refresh_token, &next), FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
    ASSERT_STR_EQ(next.error, "invalid_grant");
    destroy_test_server(srv);
}

TEST(no_domain_or_no_scopes_give_nothing) {
    ForgoAuthOAuthServer *srv = shop_server(0);
    ForgoAuthStore *st = forgo_auth_oauth_get_store(srv);
    ForgoAuthOAuthTokenResponse r, next;
    ASSERT_EQ(shop_login(srv, "openid a", &r), FORGO_AUTH_OAUTH_OK);

    /* The last scope of the domain is deleted: the deleted ones don't come back */
    ForgoAuthStoreDomain *d = calloc(1, sizeof(*d));
    *d = *st->ops->find_domain(st, "shop");
    d->num_scopes = 0;
    ASSERT_EQ(st->ops->put_domain(st, d), 0);
    ASSERT_EQ(refresh_as(srv, "app", NULL, r.refresh_token, &next), FORGO_AUTH_OAUTH_OK);
    ASSERT_STR_EQ(next.scope, "openid");
    ASSERT_EQ(shop_login(srv, "a", &r), FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE);

    /* A client that belongs nowhere: nobody says who may log in */
    put_in_domain(st, "app", "");
    put_in_domain(st, "api", "");
    ASSERT_EQ(shop_login(srv, "openid", &r), FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED);
    ASSERT_EQ(refresh_as(srv, "app", NULL, next.refresh_token, &r), FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
    ForgoAuthOAuthTokenRequest own = {.grant_type = "client_credentials", .client_id = "api",
                                      .client_secret = "s3cret", .scope = "a"};
    ASSERT_EQ(forgo_auth_oauth_token(srv, &own, &r), FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED);
    ASSERT_STR_EQ(r.access_token, "");
    free(d);
    destroy_test_server(srv);
}

TEST(refresh_can_ask_for_less) {
    ForgoAuthOAuthServer *srv = shop_server(0);
    ForgoAuthStore *st = forgo_auth_oauth_get_store(srv);
    ForgoAuthOAuthTokenResponse r, next;
    ASSERT_EQ(st->ops->add_user_role(st, "usr_1", "shop", "staff"), 0);
    ASSERT_EQ(shop_login(srv, "openid a b", &r), FORGO_AUTH_OAUTH_OK);
    ForgoAuthOAuthTokenRequest q = {.grant_type = "refresh_token", .client_id = "app",
                                    .refresh_token = r.refresh_token, .scope = "a c"};
    /* More than was granted: refused, and the login goes on */
    ASSERT_EQ(forgo_auth_oauth_token(srv, &q, &next), FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE);
    q.scope = "a";
    ASSERT_EQ(forgo_auth_oauth_token(srv, &q, &next), FORGO_AUTH_OAUTH_OK);
    ASSERT_STR_EQ(next.scope, "a");
    ASSERT_STR_EQ(next.id_token, "");
    /* Only this once */
    ASSERT_EQ(refresh_as(srv, "app", NULL, next.refresh_token, &r), FORGO_AUTH_OAUTH_OK);
    ASSERT_STR_EQ(r.scope, "openid a b");

    /* The client loses a scope: its logins go on without */
    ForgoAuthStoreClient c = *st->ops->find_client(st, "app");
    snprintf(c.allowed_scopes, sizeof(c.allowed_scopes), "b");
    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    ASSERT_EQ(refresh_as(srv, "app", NULL, r.refresh_token, &next), FORGO_AUTH_OAUTH_OK);
    ASSERT_STR_EQ(next.scope, "openid b");
    destroy_test_server(srv);
}

TEST(device_gets_what_the_user_was_shown) {
    ForgoAuthOAuthServer *srv = shop_server(0);
    ForgoAuthStore *st = forgo_auth_oauth_get_store(srv);
    ForgoAuthStoreClient c = *st->ops->find_client(st, "app");
    c.grant_types = 1 | 4;
    ASSERT_EQ(st->ops->put_client(st, &c), 0);
    ForgoAuthOAuthDeviceRequest q = {.client_id = "app", .scope = "a b"};
    ForgoAuthOAuthDeviceResponse d;
    ForgoAuthOAuthTokenResponse r, next;
    char shown[FORGO_AUTH_OAUTH_MAX_SCOPE];
    ASSERT_EQ(forgo_auth_oauth_device_authorize(srv, &q, &d), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(forgo_auth_oauth_user_scope(srv, "app", "usr_1", "a b", shown, sizeof(shown)), FORGO_AUTH_OAUTH_OK);
    ASSERT_STR_EQ(shown, "a");
    /* A role between the page and the answer, or later, adds nothing */
    ASSERT_EQ(st->ops->add_user_role(st, "usr_1", "shop", "staff"), 0);
    ASSERT_EQ(forgo_auth_oauth_device_approve(srv, d.user_code, "usr_1", shown), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(poll_device(srv, "app", NULL, d.device_code, &r), FORGO_AUTH_OAUTH_OK);
    ASSERT_STR_EQ(r.scope, "a");
    ASSERT_EQ(refresh_as(srv, "app", NULL, r.refresh_token, &next), FORGO_AUTH_OAUTH_OK);
    ASSERT_STR_EQ(next.scope, "a");
    /* Nor does a form that says more than was asked for */
    ASSERT_EQ(forgo_auth_oauth_device_authorize(srv, &q, &d), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(forgo_auth_oauth_device_approve(srv, d.user_code, "usr_1", "a c openid"), FORGO_AUTH_OAUTH_OK);
    ASSERT_EQ(poll_device(srv, "app", NULL, d.device_code, &r), FORGO_AUTH_OAUTH_OK);
    ASSERT_STR_EQ(r.scope, "a");
    destroy_test_server(srv);
}

TEST(user_can_say_no) {
    ForgoAuthOAuthServer *srv = attacked_server();
    ForgoAuthOAuthAuthzRequest q = {
        .response_type = "code", .client_id = "pub", .redirect_uri = APP_CB, .scope = "read",
        .state = "a&b", .code_challenge = CHALLENGE, .code_challenge_method = "S256",
        .user_id = "usr_test", .denied = 1};
    ForgoAuthOAuthAuthzResponse a;
    ASSERT_EQ(forgo_auth_oauth_authorize(srv, &q, &a), FORGO_AUTH_OAUTH_OK);
    ASSERT_STR_EQ(a.code, "");
    ASSERT_STR_EQ(a.redirect_to, APP_CB "?error=access_denied&state=a%26b&iss=https%3A%2F%2Ftest.example.com");
    q.redirect_uri = "https://evil.example/";
    ASSERT_NEQ(forgo_auth_oauth_authorize(srv, &q, &a), FORGO_AUTH_OAUTH_OK);
    ASSERT_STR_EQ(a.redirect_to, "");
    destroy_test_server(srv);
}

TEST(exchange_refuses_what_it_doesnt_do) {
    ForgoAuthOAuthServer *srv = shop_server(0);
    ForgoAuthOAuthTokenResponse r, x;
    ASSERT_EQ(shop_login(srv, "a", &r), FORGO_AUTH_OAUTH_OK);
    ForgoAuthOAuthTokenRequest q = {
        .grant_type = EXCHANGE_GRANT, .client_id = "api", .client_secret = "s3cret",
        .subject_token = r.access_token, .subject_token_type = ACCESS_TOKEN_TYPE};
    ForgoAuthOAuthTokenRequest actor = q, resource = q, type = q;
    actor.actor_token = r.access_token;
    resource.resource = "https://other.example";
    type.requested_token_type = "urn:ietf:params:oauth:token-type:refresh_token";
    ASSERT_EQ(forgo_auth_oauth_token(srv, &actor, &x), FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST);
    ASSERT_EQ(forgo_auth_oauth_token(srv, &resource, &x), FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST);
    ASSERT_STR_EQ(x.error, "invalid_target");
    ASSERT_EQ(forgo_auth_oauth_token(srv, &type, &x), FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST);
    q.resource = "https://test.example.com";
    q.requested_token_type = ACCESS_TOKEN_TYPE;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &q, &x), FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

TEST(tokens_end_with_their_login) {
    ForgoAuthOAuthServer *srv = shop_server(0);
    ForgoAuthStore *st = forgo_auth_oauth_get_store(srv);
    ForgoAuthOAuthTokenResponse r, x, y;
    char json[2048], one[2048], two[2048];
    ASSERT_EQ(shop_login(srv, "openid a", &r), FORGO_AUTH_OAUTH_OK);
    ForgoAuthOAuthTokenRequest e = {
        .grant_type = EXCHANGE_GRANT, .client_id = "api", .client_secret = "s3cret",
        .subject_token = r.access_token, .subject_token_type = ACCESS_TOKEN_TYPE, .scope = "a"};
    ASSERT_EQ(forgo_auth_oauth_token(srv, &e, &x), FORGO_AUTH_OAUTH_OK);
    e.subject_token = x.access_token;
    ASSERT_EQ(forgo_auth_oauth_token(srv, &e, &y), FORGO_AUTH_OAUTH_OK);
    /* No later than the first */
    int exp1 = 1, exp2 = 2;
    decode_jwt_payload(r.access_token, one, sizeof(one));
    decode_jwt_payload(y.access_token, two, sizeof(two));
    forgo_json_find_int(one, "exp", &exp1);
    forgo_json_find_int(two, "exp", &exp2);
    ASSERT_EQ(exp1, exp2);
    /* userinfo is for openid */
    ASSERT_EQ(forgo_auth_oauth_userinfo(srv, y.access_token, json, sizeof(json)), FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE);
    ASSERT(forgo_auth_oauth_userinfo(srv, r.access_token, json, sizeof(json)) > 0);

    ASSERT(st->ops->revoke_sessions_for_user(st, "usr_1") > 0);
    ASSERT_EQ(forgo_auth_oauth_userinfo(srv, r.access_token, json, sizeof(json)), -1);
    ASSERT_EQ(forgo_auth_oauth_token(srv, &e, &y), FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
    forgo_auth_oauth_introspect(srv, x.access_token, json, sizeof(json));
    ASSERT_STR_EQ(json, "{\"active\":false}");
    destroy_test_server(srv);
}

TEST(store_has_no_usable_tokens) {
    ForgoAuthOAuthServer *srv = shop_server(0);
    ForgoAuthStore *st = forgo_auth_oauth_get_store(srv);
    ForgoAuthOAuthTokenResponse r, next;
    ASSERT_EQ(shop_login(srv, "a", &r), FORGO_AUTH_OAUTH_OK);
    ASSERT_NULL(st->ops->find_session(st, r.refresh_token));
    uint8_t hash[32];
    char key[64];
    forgo_crypto_sha256(r.refresh_token, strlen(r.refresh_token), hash);
    forgo_base64url_encode(hash, 32, key, sizeof(key));
    ASSERT_NOT_NULL(st->ops->find_session(st, key));
    ASSERT_EQ(refresh_as(srv, "app", NULL, key, &next), FORGO_AUTH_OAUTH_ERR_INVALID_GRANT);
    ASSERT_EQ(refresh_as(srv, "app", NULL, r.refresh_token, &next), FORGO_AUTH_OAUTH_OK);
    destroy_test_server(srv);
}

TEST(key_userinfo_works_after_rotation) {
    ForgoAuthOAuthTokenResponse r = {0};
    ForgoAuthOAuthTokenRequest treq;
    ForgoAuthOAuthAuthzResponse aresp;
    ForgoAuthOAuthServer *srv;
    server_with_login(&srv, &r, &treq, &aresp);
    ASSERT_NOT_NULL(forgo_auth_oauth_rotate_signing_key(srv));
    char json[2048];
    ASSERT(forgo_auth_oauth_userinfo(srv, r.access_token, json, sizeof(json)) > 0);
    ASSERT_NOT_NULL(strstr(json, "\"sub\":\"usr_login\""));
    destroy_test_server(srv);
}


/* ========================================================================= */
/*  Main                                                                     */
/* ========================================================================= */

int main(void) {
    fprintf(stderr, "\n=== forgo_auth_oauth tests ===\n\n");

    /* Lifecycle */
    RUN(oauth_create_destroy);
    RUN(oauth_create_default_store);

    /* Client registration */
    RUN(oauth_add_public_client);
    RUN(oauth_add_confidential_client);
    RUN(oauth_add_duplicate_client);
    RUN(oauth_remove_client);
    RUN(oauth_add_client_ext);

    /* Client credentials */
    RUN(oauth_client_credentials_success);
    RUN(oauth_client_credentials_bad_secret);
    RUN(oauth_client_credentials_unknown_client);
    RUN(oauth_client_credentials_no_secret);

    /* Authorization code + PKCE */
    RUN(oauth_authz_code_pkce_flow);
    RUN(oauth_authz_missing_pkce);
    RUN(oauth_authz_wrong_verifier);
    RUN(oauth_authz_wrong_redirect_uri);
    RUN(oauth_authz_unknown_client);

    /* Device flow */
    RUN(oauth_device_flow);
    RUN(oauth_device_unknown_client);
    RUN(oauth_device_approve_bad_code);

    /* Refresh tokens */
    RUN(oauth_refresh_token_from_device);
    RUN(oauth_refresh_token_invalid);
    RUN(oauth_refresh_rejected_for_disabled_user);

    /* Dynamic authorization (refresh re-evaluates roles) */
    RUN(oauth_refresh_preserves_user_sub);
    RUN(oauth_refresh_token_works_once_for_as_long_as_it_rotates);
    RUN(oauth_stored_auth_code_is_the_users_and_works_once);
    RUN(oauth_device_code_gives_tokens_once);
    RUN(attack_challenge_adds_claims);
    RUN(attack_names_add_claims);
    RUN(attack_without_the_client_secret);
    RUN(attack_approval_by_nobody);
    RUN(attack_code_sent_elsewhere);
    RUN(attack_by_a_user_who_is_gone);
    RUN(attack_grants_and_scopes_a_client_lacks);
    RUN(attack_on_revocation_and_exchange);
    RUN(oauth_refresh_resolves_current_roles);
    RUN(oauth_refresh_removes_revoked_roles);
    RUN(oauth_refresh_client_credentials_no_user);
    RUN(oauth_refresh_mints_id_token);
    RUN(oauth_device_approve_captures_user_id);

    /* Token revocation */
    RUN(oauth_revoke_access_token);
    RUN(oauth_revoke_unknown_token);
    RUN(oauth_revoke_null_token);

    /* Token introspection */
    RUN(oauth_introspect_valid_token);
    RUN(oauth_introspect_garbage_token);
    RUN(oauth_introspect_empty_token);

    /* JWKS */
    RUN(oauth_jwks_format);

    /* Discovery */
    RUN(oauth_discovery_format);

    /* Error strings */
    RUN(oauth_error_strings);

    /* Invalid grants */
    RUN(oauth_token_missing_grant_type);
    RUN(oauth_token_unknown_grant_type);

    /* JWT structure */
    RUN(oauth_jwt_has_three_parts);
    RUN(oauth_jwt_header_has_eddsa);

    /* Signing key rotation */
    RUN(key_rotate_new_tokens_verify_with_old);
    RUN(key_jwks_shows_both_during_transition);
    RUN(key_jwks_after_retirement_shows_one);
    RUN(key_auth_code_survives_rotation);
    RUN(key_rotate_twice_three_keys);
    RUN(key_rotate_at_max_capacity_fails);
    RUN(key_retired_key_token_rejected);
    RUN(key_unknown_kid_rejected);
    RUN(key_empty_kid_no_match);
    RUN(key_retire_active_rejected);
    RUN(key_retire_nonexistent_kid);
    RUN(key_sequential_rotations_graceful);
    RUN(key_info_json_format);
    RUN(key_kid_spoofing_rejected);
    RUN(roles_say_which_scopes_a_user_gets);
    RUN(members_only_lets_in_members_only);
    RUN(no_domain_or_no_scopes_give_nothing);
    RUN(refresh_can_ask_for_less);
    RUN(device_gets_what_the_user_was_shown);
    RUN(user_can_say_no);
    RUN(exchange_refuses_what_it_doesnt_do);
    RUN(tokens_end_with_their_login);
    RUN(store_has_no_usable_tokens);
    RUN(key_userinfo_works_after_rotation);

    return test_summary();
}
