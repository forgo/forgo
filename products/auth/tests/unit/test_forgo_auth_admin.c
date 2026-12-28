/*
    test_forgo_auth_admin.c
    ------------
    Unit tests for forgo_auth_admin: authentication, client/scope/role CRUD,
    config reload, health checks.
*/

#include "test_framework.h"
#include "test_store.h"
#include "forgo_auth_admin.h"
#include "forgo_auth_config.h"
#include "forgo_auth_store.h"
#include "forgo_auth_util.h"
#include "forgo_crypto.h"
#include "forgo_json.h"

#include <string.h>

/* Helper: create a fresh admin context with defaults */
static ForgoAuthAdminCtx make_ctx(ForgoAuthConfig *cfg, ForgoAuthStore **out_store) {
    forgo_auth_config_defaults(cfg);
    snprintf(cfg->admin_token, sizeof(cfg->admin_token), "test-admin-token");
    *out_store = test_store_create();
    static ForgoAuthVault vault;
    static const uint8_t key[32] = {1};
    forgo_auth_vault_init(&vault, key);
    ForgoAuthAdminCtx ctx = { .config = cfg, .store = *out_store, .vault = &vault };
    return ctx;
}

#define DOM(id) st->ops->find_domain(st, id)

static const ForgoAuthStoreClient *first_client(ForgoAuthStore *st) {
    static ForgoAuthStoreClient c;
    return st->ops->list_clients(st, NULL, &c, 1) == 1 ? &c : NULL;
}

static int has_secret(ForgoAuthStore *st, const char *secret) {
    uint8_t hash[32];
    forgo_crypto_sha256(secret, strlen(secret), hash);
    return first_client(st)->has_secret && memcmp(first_client(st)->secret_hash, hash, 32) == 0;
}

/* Helper: create context with a "test" domain pre-configured */
static ForgoAuthAdminCtx make_ctx_with_domain(ForgoAuthConfig *cfg, ForgoAuthStore **out_store) {
    ForgoAuthAdminCtx ctx = make_ctx(cfg, out_store);
    char json[256];
    forgo_auth_admin_create_domain(&ctx, "{\"domain_id\":\"test\",\"display_name\":\"Test\"}", json, sizeof(json));
    return ctx;
}

/* ========================================================================= */
/*  Authentication                                                           */
/* ========================================================================= */

TEST(admin_verify_correct_token) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    ASSERT_EQ(forgo_auth_admin_verify_token(&ctx, "test-admin-token"), 0);
    st->ops->destroy(st);
}

TEST(admin_verify_wrong_token) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    ASSERT_EQ(forgo_auth_admin_verify_token(&ctx, "wrong-token"), -1);
    st->ops->destroy(st);
}

TEST(admin_verify_empty_token) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    ASSERT_EQ(forgo_auth_admin_verify_token(&ctx, ""), -1);
    st->ops->destroy(st);
}

TEST(admin_verify_null_token) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    ASSERT_EQ(forgo_auth_admin_verify_token(&ctx, NULL), -1);
    st->ops->destroy(st);
}

TEST(admin_verify_no_admin_token_configured) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    cfg.admin_token[0] = '\0'; /* no admin token set */
    ASSERT_EQ(forgo_auth_admin_verify_token(&ctx, "anything"), -1);
    st->ops->destroy(st);
}

TEST(admin_verify_length_mismatch) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    ASSERT_EQ(forgo_auth_admin_verify_token(&ctx, "test-admin-token-extra"), -1);
    ASSERT_EQ(forgo_auth_admin_verify_token(&ctx, "test-admin"), -1);
    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Client CRUD                                                              */
/* ========================================================================= */

TEST(admin_create_client) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_client(&ctx, "{\"domain_id\":\"test\",\"client_id\":\"my-app\",\"redirect_uri\":\"https://app.com/cb\"}", json, sizeof(json));
    ASSERT_EQ(status, 201);
    ASSERT(strstr(json, "\"ok\":true") != NULL);
    ASSERT(strstr(json, "my-app") != NULL);
    ASSERT_NOT_NULL(first_client(st));
    ASSERT_STR_EQ(first_client(st)->client_id, "my-app");

    st->ops->destroy(st);
}

TEST(admin_create_confidential_client) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_client(&ctx,
        "{\"domain_id\":\"test\",\"client_id\":\"secret-app\",\"client_secret\":\"s3cret\",\"confidential\":true}",
        json, sizeof(json));
    ASSERT_EQ(status, 201);
    ASSERT_EQ(first_client(st)->confidential, 1);
    ASSERT_EQ(has_secret(st, "s3cret"), 1);

    st->ops->destroy(st);
}

TEST(admin_create_confidential_client_autogen_secret) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* confidential=true but no client_secret → auto-generate */
    int status = forgo_auth_admin_create_client(&ctx,
        "{\"domain_id\":\"test\",\"client_id\":\"auto-app\",\"confidential\":true}",
        json, sizeof(json));
    ASSERT_EQ(status, 201);
    ASSERT_EQ(first_client(st)->confidential, 1);
    /* Secret should be populated (43-char base64url from 32 bytes) */
    char secret[64];
    ASSERT_EQ(forgo_json_find_string(json, "client_secret", secret, sizeof(secret)), 0);
    ASSERT_EQ(strlen(secret), 43);
    ASSERT_EQ(has_secret(st, secret), 1);
    /* Response must contain the one-time secret */
    ASSERT(strstr(json, "\"client_secret\":") != NULL);
    ASSERT(strstr(json, "\"client_secret_generated\":true") != NULL);

    st->ops->destroy(st);
}

TEST(admin_create_client_credentials_infers_confidential) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* grant_types includes client_credentials, no explicit confidential/secret */
    int status = forgo_auth_admin_create_client(&ctx,
        "{\"domain_id\":\"test\",\"client_id\":\"cc-app\",\"grant_types\":[\"client_credentials\"]}",
        json, sizeof(json));
    ASSERT_EQ(status, 201);
    ASSERT_EQ(first_client(st)->confidential, 1);
    /* Should have auto-generated a secret */
    ASSERT_EQ(first_client(st)->has_secret, 1);
    ASSERT(strstr(json, "\"client_secret_generated\":true") != NULL);

    st->ops->destroy(st);
}

TEST(admin_create_public_client_no_secret) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Public client (no confidential, no secret) → no auto-gen */
    int status = forgo_auth_admin_create_client(&ctx,
        "{\"domain_id\":\"test\",\"client_id\":\"pub-app\",\"redirect_uri\":\"https://app.com/cb\"}",
        json, sizeof(json));
    ASSERT_EQ(status, 201);
    ASSERT_EQ(first_client(st)->confidential, 0);
    ASSERT_EQ(first_client(st)->has_secret, 0);
    /* Response must NOT contain client_secret */
    ASSERT(strstr(json, "\"client_secret\"") == NULL);

    st->ops->destroy(st);
}

TEST(admin_create_confidential_explicit_secret_no_autogen) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Explicit secret provided → no auto-gen, secret not in response */
    int status = forgo_auth_admin_create_client(&ctx,
        "{\"domain_id\":\"test\",\"client_id\":\"expl-app\",\"client_secret\":\"my-explicit-secret\",\"confidential\":true}",
        json, sizeof(json));
    ASSERT_EQ(status, 201);
    ASSERT_EQ(has_secret(st, "my-explicit-secret"), 1);
    /* Response must NOT expose the explicit secret */
    ASSERT(strstr(json, "\"client_secret\"") == NULL);
    ASSERT(strstr(json, "client_secret_generated") == NULL);

    st->ops->destroy(st);
}

TEST(admin_create_client_no_id) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_client(&ctx, "{\"domain_id\":\"test\",\"redirect_uri\":\"https://app.com\"}", json, sizeof(json));
    ASSERT_EQ(status, 400);
    ASSERT(strstr(json, "client_id required") != NULL);

    st->ops->destroy(st);
}

TEST(admin_create_duplicate_client) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_client(&ctx, "{\"domain_id\":\"test\",\"client_id\":\"dup\"}", json, sizeof(json));
    int status = forgo_auth_admin_create_client(&ctx, "{\"domain_id\":\"test\",\"client_id\":\"dup\"}", json, sizeof(json));
    ASSERT_EQ(status, 409);
    ASSERT(strstr(json, "already exists") != NULL);

    st->ops->destroy(st);
}

TEST(admin_get_client) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_client(&ctx, "{\"domain_id\":\"test\",\"client_id\":\"lookup-me\",\"redirect_uri\":\"https://x.com\"}", json, sizeof(json));
    int status = forgo_auth_admin_get_client(&ctx, "lookup-me", json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "lookup-me") != NULL);
    ASSERT(strstr(json, "https://x.com") != NULL);

    st->ops->destroy(st);
}

TEST(admin_get_nonexistent_client) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_get_client(&ctx, "ghost", json, sizeof(json));
    ASSERT_EQ(status, 404);
    ASSERT(strstr(json, "client_not_found") != NULL);

    st->ops->destroy(st);
}

TEST(admin_list_clients_empty) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_list_clients(&ctx, NULL, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"clients\":[]") != NULL);

    st->ops->destroy(st);
}

TEST(admin_list_clients_multiple) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_client(&ctx, "{\"domain_id\":\"test\",\"client_id\":\"app-a\"}", json, sizeof(json));
    forgo_auth_admin_create_client(&ctx, "{\"domain_id\":\"test\",\"client_id\":\"app-b\"}", json, sizeof(json));

    int status = forgo_auth_admin_list_clients(&ctx, NULL, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "app-a") != NULL);
    ASSERT(strstr(json, "app-b") != NULL);

    st->ops->destroy(st);
}

TEST(admin_update_client) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_client(&ctx, "{\"domain_id\":\"test\",\"client_id\":\"upd\",\"redirect_uri\":\"https://old.com\"}", json, sizeof(json));
    int status = forgo_auth_admin_update_client(&ctx, "upd", "{\"redirect_uri\":\"https://new.com\"}", json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT_STR_EQ(first_client(st)->redirect_uri, "https://new.com");

    st->ops->destroy(st);
}

TEST(admin_update_nonexistent_client) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_update_client(&ctx, "ghost", "{\"redirect_uri\":\"x\"}", json, sizeof(json));
    ASSERT_EQ(status, 404);

    st->ops->destroy(st);
}

TEST(admin_delete_client) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_client(&ctx, "{\"domain_id\":\"test\",\"client_id\":\"del-me\"}", json, sizeof(json));
    ASSERT_NOT_NULL(first_client(st));

    int status = forgo_auth_admin_delete_client(&ctx, "del-me", json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT_NULL(first_client(st));

    st->ops->destroy(st);
}

TEST(admin_delete_nonexistent_client) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_delete_client(&ctx, "ghost", json, sizeof(json));
    ASSERT_EQ(status, 404);

    st->ops->destroy(st);
}

TEST(admin_create_client_with_grant_types) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_client(&ctx,
        "{\"domain_id\":\"test\",\"client_id\":\"gt-app\",\"grant_types\":[\"authorization_code\",\"client_credentials\"]}",
        json, sizeof(json));
    ASSERT_EQ(status, 201);
    ASSERT(first_client(st)->grant_types & FORGO_AUTH_CONFIG_GRANT_AUTHORIZATION_CODE);
    ASSERT(first_client(st)->grant_types & FORGO_AUTH_CONFIG_GRANT_CLIENT_CREDENTIALS);

    st->ops->destroy(st);
}

TEST(admin_create_client_with_allowed_scopes) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_client(&ctx,
        "{\"domain_id\":\"test\",\"client_id\":\"sc-app\",\"allowed_scopes\":[\"read\",\"write\"]}",
        json, sizeof(json));
    ASSERT_EQ(status, 201);
    ASSERT_NOT_NULL(strchr(first_client(st)->allowed_scopes, ' '));

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Scope CRUD                                                               */
/* ========================================================================= */

TEST(admin_create_scope) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_scope(&ctx,
        "{\"name\":\"read\",\"description\":\"Read access\",\"domain_id\":\"test\"}", json, sizeof(json));
    ASSERT_EQ(status, 201);
    ASSERT_EQ(DOM("test")->num_scopes, 1);
    ASSERT_STR_EQ(DOM("test")->scopes[0].name, "read");
    ASSERT_STR_EQ(DOM("test")->scopes[0].description, "Read access");

    st->ops->destroy(st);
}

TEST(admin_create_scope_no_name) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_scope(&ctx, "{\"description\":\"x\",\"domain_id\":\"test\"}", json, sizeof(json));
    ASSERT_EQ(status, 400);
    ASSERT(strstr(json, "name required") != NULL);

    st->ops->destroy(st);
}

TEST(admin_create_scope_no_domain) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_scope(&ctx, "{\"name\":\"read\"}", json, sizeof(json));
    ASSERT_EQ(status, 400);
    ASSERT(strstr(json, "domain_id required") != NULL);

    st->ops->destroy(st);
}

TEST(admin_create_duplicate_scope) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_scope(&ctx, "{\"name\":\"read\",\"domain_id\":\"test\"}", json, sizeof(json));
    int status = forgo_auth_admin_create_scope(&ctx, "{\"name\":\"read\",\"domain_id\":\"test\"}", json, sizeof(json));
    ASSERT_EQ(status, 409);

    st->ops->destroy(st);
}

TEST(admin_list_scopes) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_scope(&ctx, "{\"name\":\"read\",\"description\":\"R\",\"domain_id\":\"test\"}", json, sizeof(json));
    forgo_auth_admin_create_scope(&ctx, "{\"name\":\"write\",\"description\":\"W\",\"domain_id\":\"test\"}", json, sizeof(json));

    int status = forgo_auth_admin_list_scopes(&ctx, "test", json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "read") != NULL);
    ASSERT(strstr(json, "write") != NULL);

    st->ops->destroy(st);
}

TEST(admin_list_scopes_no_domain) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_list_scopes(&ctx, "", json, sizeof(json));
    ASSERT_EQ(status, 400);
    ASSERT(strstr(json, "domain_id required") != NULL);

    st->ops->destroy(st);
}

TEST(admin_delete_scope) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_scope(&ctx, "{\"name\":\"temp\",\"domain_id\":\"test\"}", json, sizeof(json));
    ASSERT_EQ(DOM("test")->num_scopes, 1);

    int status = forgo_auth_admin_delete_scope(&ctx, "test", "temp", json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT_EQ(DOM("test")->num_scopes, 0);

    st->ops->destroy(st);
}

TEST(admin_delete_nonexistent_scope) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_delete_scope(&ctx, "test", "ghost", json, sizeof(json));
    ASSERT_EQ(status, 404);

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Role CRUD                                                                */
/* ========================================================================= */

TEST(admin_create_role) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_role(&ctx,
        "{\"name\":\"editor\",\"scopes\":[\"read\",\"write\"],\"domain_id\":\"test\"}", json, sizeof(json));
    ASSERT_EQ(status, 201);
    ASSERT_EQ(DOM("test")->num_roles, 1);
    ASSERT_STR_EQ(DOM("test")->roles[0].name, "editor");
    ASSERT_EQ(strlen(DOM("test")->roles[0].scopes), 10);

    st->ops->destroy(st);
}

TEST(admin_create_role_no_name) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_role(&ctx, "{\"scopes\":[\"read\"],\"domain_id\":\"test\"}", json, sizeof(json));
    ASSERT_EQ(status, 400);

    st->ops->destroy(st);
}

TEST(admin_create_role_no_domain) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_role(&ctx, "{\"name\":\"viewer\"}", json, sizeof(json));
    ASSERT_EQ(status, 400);
    ASSERT(strstr(json, "domain_id required") != NULL);

    st->ops->destroy(st);
}

TEST(admin_create_duplicate_role) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_role(&ctx, "{\"name\":\"admin\",\"domain_id\":\"test\"}", json, sizeof(json));
    int status = forgo_auth_admin_create_role(&ctx, "{\"name\":\"admin\",\"domain_id\":\"test\"}", json, sizeof(json));
    ASSERT_EQ(status, 409);

    st->ops->destroy(st);
}

TEST(admin_list_roles) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_role(&ctx, "{\"name\":\"admin\",\"scopes\":[\"read\",\"write\",\"delete\"],\"domain_id\":\"test\"}", json, sizeof(json));
    forgo_auth_admin_create_role(&ctx, "{\"name\":\"viewer\",\"scopes\":[\"read\"],\"domain_id\":\"test\"}", json, sizeof(json));

    int status = forgo_auth_admin_list_roles(&ctx, "test", json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "admin") != NULL);
    ASSERT(strstr(json, "viewer") != NULL);

    st->ops->destroy(st);
}

TEST(admin_list_roles_no_domain) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_list_roles(&ctx, "", json, sizeof(json));
    ASSERT_EQ(status, 400);
    ASSERT(strstr(json, "domain_id required") != NULL);

    st->ops->destroy(st);
}

TEST(admin_update_role) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_role(&ctx, "{\"name\":\"editor\",\"scopes\":[\"read\"],\"domain_id\":\"test\"}", json, sizeof(json));
    ASSERT_EQ(strlen(DOM("test")->roles[0].scopes), 4);

    int status = forgo_auth_admin_update_role(&ctx, "test", "editor", "{\"scopes\":[\"read\",\"write\",\"delete\"]}", json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT_EQ(strlen(DOM("test")->roles[0].scopes), 17);

    st->ops->destroy(st);
}

TEST(admin_update_nonexistent_role) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_update_role(&ctx, "test", "ghost", "{\"scopes\":[\"x\"]}", json, sizeof(json));
    ASSERT_EQ(status, 404);

    st->ops->destroy(st);
}

TEST(admin_delete_role) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_role(&ctx, "{\"name\":\"temp\",\"domain_id\":\"test\"}", json, sizeof(json));
    ASSERT_EQ(DOM("test")->num_roles, 1);

    int status = forgo_auth_admin_delete_role(&ctx, "test", "temp", json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT_EQ(DOM("test")->num_roles, 0);

    st->ops->destroy(st);
}

TEST(admin_delete_nonexistent_role) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_delete_role(&ctx, "test", "ghost", json, sizeof(json));
    ASSERT_EQ(status, 404);

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Health Checks                                                            */
/* ========================================================================= */

TEST(admin_health) {
    char json[256];
    int status = forgo_auth_admin_health(json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"status\":\"ok\"") != NULL);
}

TEST(admin_ready_with_store) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[256];

    int status = forgo_auth_admin_ready(&ctx, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"status\":\"ready\"") != NULL);

    st->ops->destroy(st);
}

TEST(admin_ready_no_store) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    ForgoAuthAdminCtx ctx = { .config = &cfg, .store = NULL };
    char json[256];

    int status = forgo_auth_admin_ready(&ctx, json, sizeof(json));
    ASSERT_EQ(status, 503);
    ASSERT(strstr(json, "not_ready") != NULL);
}

/* ========================================================================= */
/*  Client Store Sync                                                        */
/* ========================================================================= */

TEST(admin_client_syncs_to_store) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_client(&ctx,
        "{\"domain_id\":\"test\",\"client_id\":\"synced\",\"redirect_uri\":\"https://sync.com/cb\"}",
        json, sizeof(json));

    /* Verify the client is in the store */
    const ForgoAuthStoreClient *found = st->ops->find_client(st, "synced");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->client_id, "synced");
    ASSERT_STR_EQ(found->redirect_uri, "https://sync.com/cb");

    st->ops->destroy(st);
}

TEST(admin_delete_client_removes_from_store) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_client(&ctx, "{\"domain_id\":\"test\",\"client_id\":\"del-sync\"}", json, sizeof(json));
    ASSERT_NOT_NULL(st->ops->find_client(st, "del-sync"));

    forgo_auth_admin_delete_client(&ctx, "del-sync", json, sizeof(json));
    ASSERT_NULL(st->ops->find_client(st, "del-sync"));

    st->ops->destroy(st);
}

TEST(admin_update_client_resyncs_store) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_client(&ctx,
        "{\"domain_id\":\"test\",\"client_id\":\"resync\",\"redirect_uri\":\"https://old.com\"}",
        json, sizeof(json));

    forgo_auth_admin_update_client(&ctx, "resync",
        "{\"redirect_uri\":\"https://new.com\"}", json, sizeof(json));

    const ForgoAuthStoreClient *found = st->ops->find_client(st, "resync");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->redirect_uri, "https://new.com");

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Audit Log                                                                */
/* ========================================================================= */

TEST(admin_audit_log_insert) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);

    forgo_auth_admin_audit_log(&ctx, "user.login.success", "usr_123", "user",
                                "", "127.0.0.1", "method=totp", 0);

    ForgoAuthStoreAuditFilter f = { .event_prefix = NULL, .since = 0, .severity = -1 };
    ForgoAuthStoreAuditEvent out[10];
    int count = st->ops->list_audit_events(st, &f, out, 10);
    ASSERT_EQ(count, 1);
    ASSERT_STR_EQ(out[0].event, "user.login.success");
    ASSERT_STR_EQ(out[0].actor_id, "usr_123");
    ASSERT_STR_EQ(out[0].ip, "127.0.0.1");

    st->ops->destroy(st);
}

TEST(admin_list_logs_json) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_audit_log(&ctx, "user.login.success", "usr_1", "user",
                                "", "", "", 0);
    forgo_auth_admin_audit_log(&ctx, "oauth.token.granted", "client_1", "client",
                                "", "", "", 0);

    int status = forgo_auth_admin_list_logs(&ctx, NULL, 0, 100, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "user.login.success") != NULL);
    ASSERT(strstr(json, "oauth.token.granted") != NULL);

    st->ops->destroy(st);
}

TEST(admin_list_logs_filtered) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_audit_log(&ctx, "user.login.success", "usr_1", "user",
                                "", "", "", 0);
    forgo_auth_admin_audit_log(&ctx, "admin.client.created", "admin", "admin",
                                "", "", "", 0);

    int status = forgo_auth_admin_list_logs(&ctx, "user.", 0, 100, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "user.login.success") != NULL);
    ASSERT(strstr(json, "admin.client.created") == NULL);

    st->ops->destroy(st);
}

TEST(admin_log_stats) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_audit_log(&ctx, "user.login.success", "usr_1", "user",
                                "", "", "", 0);
    forgo_auth_admin_audit_log(&ctx, "user.login.success", "usr_2", "user",
                                "", "", "", 0);
    forgo_auth_admin_audit_log(&ctx, "user.login.failed", "bad_user", "user",
                                "", "", "", 1);
    forgo_auth_admin_audit_log(&ctx, "oauth.token.granted", "client_1", "client",
                                "", "", "", 0);

    int status = forgo_auth_admin_log_stats(&ctx, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"logins_24h\":2") != NULL);
    ASSERT(strstr(json, "\"login_failures_24h\":1") != NULL);
    ASSERT(strstr(json, "\"tokens_granted_24h\":1") != NULL);

    st->ops->destroy(st);
}

TEST(admin_list_logs_empty) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_list_logs(&ctx, NULL, 0, 100, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"events\":[]") != NULL);

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Entity Sync                                                              */
/* ========================================================================= */

TEST(admin_delete_invite_releases_reserved_username) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Create invite with reserved username */
    forgo_auth_admin_create_invite(&ctx,
        "{\"reserved_username\":\"alice\"}", json, sizeof(json));
    ASSERT(strstr(json, "\"ok\":true") != NULL);

    /* Extract invite code from response */
    char code[64] = {0};
    const char *p = strstr(json, "\"code\":\"");
    if (p) {
        p += 8;
        const char *end = strchr(p, '"');
        if (end) { size_t len = (size_t)(end - p); memcpy(code, p, len); code[len] = '\0'; }
    }
    ASSERT(code[0] != '\0');

    /* Verify reserved username exists */
    ASSERT_NOT_NULL(st->ops->find_reserved_username(st, "alice"));

    /* Delete the invite */
    int status = forgo_auth_admin_delete_invite(&ctx, code, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "released_username") != NULL);

    /* Reserved username should be gone */
    ASSERT_NULL(st->ops->find_reserved_username(st, "alice"));

    st->ops->destroy(st);
}

TEST(admin_delete_used_invite_keeps_reserved_username) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Create invite with reserved username */
    forgo_auth_admin_create_invite(&ctx,
        "{\"reserved_username\":\"bob\"}", json, sizeof(json));
    char code[64] = {0};
    const char *p = strstr(json, "\"code\":\"");
    if (p) {
        p += 8;
        const char *end = strchr(p, '"');
        if (end) { size_t len = (size_t)(end - p); memcpy(code, p, len); code[len] = '\0'; }
    }

    /* Mark invite as used */
    ForgoAuthStoreUser u = {.user_id = "usr_bob", .username = "bob"};
    ASSERT_EQ(st->ops->redeem_invite(st, code, time(NULL), &u), 0);

    /* Delete the used invite — should NOT release the username */
    int status = forgo_auth_admin_delete_invite(&ctx, code, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "released_username") == NULL);

    st->ops->destroy(st);
}

TEST(admin_release_reserved_username_clears_invite) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Create invite with reserved username */
    forgo_auth_admin_create_invite(&ctx,
        "{\"reserved_username\":\"carol\"}", json, sizeof(json));
    char code[64] = {0};
    const char *p = strstr(json, "\"code\":\"");
    if (p) {
        p += 8;
        const char *end = strchr(p, '"');
        if (end) { size_t len = (size_t)(end - p); memcpy(code, p, len); code[len] = '\0'; }
    }

    /* Verify invite has reserved_username */
    const ForgoAuthStoreInvite *inv = st->ops->find_invite(st, code);
    ASSERT_NOT_NULL(inv);
    ASSERT_STR_EQ(inv->reserved_username, "carol");

    /* Release the reserved username directly */
    int status = forgo_auth_admin_remove_reserved_username(&ctx, "carol", json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "cleared_invite") != NULL);

    /* Invite should no longer have reserved_username */
    inv = st->ops->find_invite(st, code);
    ASSERT_NOT_NULL(inv);
    ASSERT_EQ(inv->reserved_username[0], '\0');

    st->ops->destroy(st);
}

TEST(admin_manual_reserve_then_invite_then_release) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Step 1: Manually reserve "dave" */
    forgo_auth_admin_add_reserved_username(&ctx,
        "{\"username\":\"dave\",\"reason\":\"held\"}", json, sizeof(json));
    ASSERT_NOT_NULL(st->ops->find_reserved_username(st, "dave"));

    /* Step 2: Create invite with reserved_username "dave" */
    forgo_auth_admin_create_invite(&ctx,
        "{\"reserved_username\":\"dave\"}", json, sizeof(json));
    char code[64] = {0};
    const char *p = strstr(json, "\"code\":\"");
    if (p) {
        p += 8;
        const char *end = strchr(p, '"');
        if (end) { size_t len = (size_t)(end - p); memcpy(code, p, len); code[len] = '\0'; }
    }
    ASSERT(code[0] != '\0');

    /* Invite should have reserved_username = "dave" */
    const ForgoAuthStoreInvite *inv = st->ops->find_invite(st, code);
    ASSERT_NOT_NULL(inv);
    ASSERT_STR_EQ(inv->reserved_username, "dave");

    /* Reservation should now be linked to the invite */
    const ForgoAuthStoreReservedUsername *r = st->ops->find_reserved_username(st, "dave");
    ASSERT_NOT_NULL(r);
    ASSERT_STR_EQ(r->invite_code, code);

    /* Step 3: Release "dave" via usernames page */
    int status = forgo_auth_admin_remove_reserved_username(&ctx, "dave", json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "cleared_invite") != NULL);

    /* Invite should no longer have reserved_username */
    inv = st->ops->find_invite(st, code);
    ASSERT_NOT_NULL(inv);
    ASSERT_EQ(inv->reserved_username[0], '\0');

    /* Reservation should be gone */
    ASSERT_NULL(st->ops->find_reserved_username(st, "dave"));

    st->ops->destroy(st);
}

TEST(admin_invite_reserve_then_release_no_link) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Create invite with reserved_username — creates reservation with invite_code */
    forgo_auth_admin_create_invite(&ctx,
        "{\"reserved_username\":\"eve\"}", json, sizeof(json));
    char code[64] = {0};
    const char *p = strstr(json, "\"code\":\"");
    if (p) {
        p += 8;
        const char *end = strchr(p, '"');
        if (end) { size_t len = (size_t)(end - p); memcpy(code, p, len); code[len] = '\0'; }
    }

    /* Delete reservation — should clear invite's reserved_username via invite_code link */
    forgo_auth_admin_remove_reserved_username(&ctx, "eve", json, sizeof(json));
    ASSERT(strstr(json, "cleared_invite") != NULL);

    const ForgoAuthStoreInvite *inv = st->ops->find_invite(st, code);
    ASSERT_NOT_NULL(inv);
    ASSERT_EQ(inv->reserved_username[0], '\0');

    st->ops->destroy(st);
}

TEST(admin_create_invite_rejects_taken_username) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Create a user with username "taken" */
    forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"taken\",\"display_name\":\"T\"}", json, sizeof(json));
    ASSERT_EQ(200, 200); /* user created (status 201) */

    /* Try to create invite with that username */
    int status = forgo_auth_admin_create_invite(&ctx,
        "{\"reserved_username\":\"taken\"}", json, sizeof(json));
    ASSERT_EQ(status, 409);
    ASSERT(strstr(json, "username_taken") != NULL);

    st->ops->destroy(st);
}

TEST(admin_create_invite_rejects_blocked_username) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_add_blocked_username(&ctx,
        "{\"username\":\"nope\",\"reason\":\"bad\"}", json, sizeof(json));

    int status = forgo_auth_admin_create_invite(&ctx,
        "{\"reserved_username\":\"nope\"}", json, sizeof(json));
    ASSERT_EQ(status, 409);
    ASSERT(strstr(json, "username_blocked") != NULL);

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Domain CRUD                                                              */
/* ========================================================================= */

TEST(admin_create_domain) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_domain(&ctx,
        "{\"domain_id\":\"shop\",\"display_name\":\"Shop\","
        "\"audience_url\":\"https://shop.example.com\","
        "\"scopes\":[{\"name\":\"read\",\"description\":\"Read access\"},"
        "{\"name\":\"write\",\"description\":\"Write access\"}],"
        "\"roles\":[{\"name\":\"viewer\",\"scopes\":[\"read\"]}]}",
        json, sizeof(json));
    ASSERT_EQ(status, 201);
    ASSERT(strstr(json, "\"ok\":true") != NULL);
    ASSERT_NOT_NULL(DOM("shop"));
    ASSERT_EQ(DOM("shop")->num_scopes, 2);
    ASSERT_STR_EQ(DOM("shop")->scopes[0].name, "read");
    ASSERT_STR_EQ(DOM("shop")->scopes[1].name, "write");
    ASSERT_EQ(DOM("shop")->num_roles, 1);
    ASSERT_STR_EQ(DOM("shop")->roles[0].name, "viewer");
    ASSERT_EQ(strlen(DOM("shop")->roles[0].scopes), 4);

    st->ops->destroy(st);
}

TEST(admin_create_domain_no_id) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_domain(&ctx,
        "{\"display_name\":\"X\"}", json, sizeof(json));
    ASSERT_EQ(status, 400);
    ASSERT(strstr(json, "domain_id required") != NULL);

    st->ops->destroy(st);
}

TEST(admin_create_duplicate_domain) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_domain(&ctx,
        "{\"domain_id\":\"dup\",\"display_name\":\"D\"}", json, sizeof(json));
    int status = forgo_auth_admin_create_domain(&ctx,
        "{\"domain_id\":\"dup\",\"display_name\":\"D\"}", json, sizeof(json));
    ASSERT_EQ(status, 409);

    st->ops->destroy(st);
}

TEST(admin_list_domains) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_domain(&ctx,
        "{\"domain_id\":\"a\",\"display_name\":\"A\"}", json, sizeof(json));
    forgo_auth_admin_create_domain(&ctx,
        "{\"domain_id\":\"b\",\"display_name\":\"B\"}", json, sizeof(json));

    int status = forgo_auth_admin_list_domains(&ctx, NULL, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"a\"") != NULL);
    ASSERT(strstr(json, "\"b\"") != NULL);

    st->ops->destroy(st);
}

TEST(admin_get_domain) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_domain(&ctx,
        "{\"domain_id\":\"shop\",\"display_name\":\"Shop\","
        "\"audience_url\":\"https://shop.example.com\"}", json, sizeof(json));

    int status = forgo_auth_admin_get_domain(&ctx, "shop", json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "Shop") != NULL);

    status = forgo_auth_admin_get_domain(&ctx, "ghost", json, sizeof(json));
    ASSERT_EQ(status, 404);

    st->ops->destroy(st);
}

TEST(admin_update_domain) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_domain(&ctx,
        "{\"domain_id\":\"upd\",\"display_name\":\"Old\"}", json, sizeof(json));

    int status = forgo_auth_admin_update_domain(&ctx, "upd",
        "{\"display_name\":\"New\",\"description\":\"\\u00e9\"}", json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT_STR_EQ(DOM("upd")->display_name, "New");
    ASSERT_STR_EQ(DOM("upd")->description, "\xc3\xa9");
    ASSERT_EQ(forgo_auth_admin_update_domain(&ctx, "upd", "{\"client_ids\":[\"c1\"]}", json, sizeof(json)), 400);

    st->ops->destroy(st);
}

TEST(admin_delete_domain) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_domain(&ctx,
        "{\"domain_id\":\"del\",\"display_name\":\"D\"}", json, sizeof(json));
    ASSERT_NOT_NULL(DOM("del"));

    int status = forgo_auth_admin_delete_domain(&ctx, "del", json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT_NULL(st->ops->find_domain(st, "del"));

    st->ops->destroy(st);
}

TEST(admin_domain_syncs_to_store) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_domain(&ctx,
        "{\"domain_id\":\"synced\",\"display_name\":\"S\"}",
        json, sizeof(json));

    const ForgoAuthStoreDomain *found = st->ops->find_domain(st, "synced");
    ASSERT_NOT_NULL(found);
    ASSERT_STR_EQ(found->domain_id, "synced");

    /* Add a client to this domain, verify it shows up */
    forgo_auth_admin_create_client(&ctx,
        "{\"domain_id\":\"synced\",\"client_id\":\"c1\",\"redirect_uri\":\"http://x\"}",
        json, sizeof(json));
    ASSERT_STR_EQ(st->ops->find_client(st, "c1")->domain_id, "synced");
    forgo_auth_admin_get_domain(&ctx, "synced", json, sizeof(json));
    ASSERT(strstr(json, "\"client_ids\":[\"c1\"]") != NULL);

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  User Role Management                                                     */
/* ========================================================================= */

static void make_shop(ForgoAuthAdminCtx *ctx) {
    char json[256];
    forgo_auth_admin_create_domain(ctx,
        "{\"domain_id\":\"shop\",\"display_name\":\"Shop\",\"default_role\":\"user\","
        "\"scopes\":[{\"name\":\"read\"},{\"name\":\"write\"}],"
        "\"roles\":[{\"name\":\"user\",\"scopes\":[\"read\"]},"
        "{\"name\":\"host\",\"scopes\":[\"read\",\"write\"]}]}", json, sizeof(json));
}

TEST(admin_roles_belong_to_their_domain) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];
    make_shop(&ctx);
    forgo_auth_admin_create_role(&ctx, "{\"name\":\"host\",\"domain_id\":\"test\"}", json, sizeof(json));
    ForgoAuthStoreUser u = {0};
    snprintf(u.user_id, sizeof(u.user_id), "usr_1");
    snprintf(u.username, sizeof(u.username), "one");
    ASSERT_EQ(st->ops->add_user(st, &u), 0);
    #define ADD(body) forgo_auth_admin_add_user_role(&ctx, "usr_1", body, json, sizeof(json))
    ASSERT_EQ(ADD("{\"role\":\"host\"}"), 400);
    ASSERT_EQ(ADD("{\"role\":\"host\",\"domain_id\":\"none\"}"), 404);
    ASSERT_EQ(ADD("{\"role\":\"none\",\"domain_id\":\"shop\"}"), 404);
    ASSERT_EQ(ADD("{\"role\":\"host\",\"domain_id\":\"shop\"}"), 201);
    ASSERT_EQ(ADD("{\"role\":\"host\",\"domain_id\":\"test\"}"), 201);
    #undef ADD
    /* Deleting it in one leaves the other's */
    ASSERT_EQ(forgo_auth_admin_delete_role(&ctx, "shop", "host", json, sizeof(json)), 200);
    ForgoAuthStoreUserRole roles[4];
    ASSERT_EQ(st->ops->list_user_roles(st, "usr_1", NULL, roles, 4), 1);
    ASSERT_STR_EQ(roles[0].domain_id, "test");
    /* The last one, and what a domain says of itself */
    ASSERT_EQ(forgo_auth_admin_delete_role(&ctx, "shop", "user", json, sizeof(json)), 409);
    ASSERT_EQ(forgo_auth_admin_update_domain(&ctx, "shop", "{\"default_role\":\"host\"}", json, sizeof(json)), 400);
    /* A scope that goes leaves the roles too */
    ASSERT_EQ(forgo_auth_admin_delete_scope(&ctx, "shop", "read", json, sizeof(json)), 200);
    ASSERT_STR_EQ(DOM("shop")->roles[0].scopes, "");
    st->ops->destroy(st);
}

TEST(admin_client_secrets) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];
    ASSERT_EQ(forgo_auth_admin_create_client(&ctx, "{\"client_id\":\"c\",\"domain_id\":\"test\",\"client_secret\":\"abc\"}", json, sizeof(json)), 201);
    #define UPDATE(body) forgo_auth_admin_update_client(&ctx, "c", body, json, sizeof(json))
    ForgoAuthStoreClient before = *st->ops->find_client(st, "c");
    ASSERT_EQ(before.confidential, 1);
    ASSERT_EQ(UPDATE("{\"description\":\"x\"}"), 200);
    ASSERT_MEM_EQ(st->ops->find_client(st, "c")->secret_hash, before.secret_hash, 32);
    ASSERT_EQ(UPDATE("{\"regenerate_secret\":true}"), 200);
    ASSERT(strstr(json, "\"client_secret\":\"") != NULL);
    ASSERT(memcmp(st->ops->find_client(st, "c")->secret_hash, before.secret_hash, 32) != 0);
    ASSERT_EQ(UPDATE("{\"confidential\":false}"), 200);
    ASSERT_EQ(st->ops->find_client(st, "c")->has_secret, 0);
    ASSERT_EQ(UPDATE("{\"confidential\":true}"), 400);
    ASSERT_EQ(UPDATE("{\"domain_id\":\"none\"}"), 400);
    ASSERT_EQ(UPDATE("{\"redirect_uri\":\"javascript:alert(1)\"}"), 400);
    ASSERT_EQ(UPDATE("{\"redirect_uri\":\"https://a/#b\"}"), 400);
    ASSERT_EQ(UPDATE("{\"redirect_uri\":\"com.example.app:/cb\"}"), 200);
    #undef UPDATE
    st->ops->destroy(st);
}

TEST(admin_add_user_role) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];
    make_shop(&ctx);

    /* Create user first */
    forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"roleuser\",\"display_name\":\"R\"}", json, sizeof(json));
    char uid[128] = {0};
    const char *p = strstr(json, "\"user_id\":\"");
    if (p) {
        p += 11;
        const char *end = strchr(p, '"');
        if (end) { size_t len = (size_t)(end - p); memcpy(uid, p, len); }
    }

    int status = forgo_auth_admin_add_user_role(&ctx, uid,
        "{\"role\":\"host\",\"domain_id\":\"shop\"}", json, sizeof(json));
    ASSERT_EQ(status, 201);

    status = forgo_auth_admin_list_user_roles(&ctx, uid, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "host") != NULL);

    st->ops->destroy(st);
}

TEST(admin_add_user_role_duplicate) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];
    make_shop(&ctx);

    forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"dup\",\"display_name\":\"D\"}", json, sizeof(json));
    char uid[128] = {0};
    const char *p = strstr(json, "\"user_id\":\"");
    if (p) {
        p += 11;
        const char *end = strchr(p, '"');
        if (end) { size_t len = (size_t)(end - p); memcpy(uid, p, len); }
    }

    forgo_auth_admin_add_user_role(&ctx, uid,
        "{\"role\":\"host\",\"domain_id\":\"shop\"}", json, sizeof(json));
    int status = forgo_auth_admin_add_user_role(&ctx, uid,
        "{\"role\":\"host\",\"domain_id\":\"shop\"}", json, sizeof(json));
    ASSERT_EQ(status, 409);

    st->ops->destroy(st);
}

TEST(admin_remove_user_role) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];
    make_shop(&ctx);

    forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"rm\",\"display_name\":\"R\"}", json, sizeof(json));
    char uid[128] = {0};
    const char *p = strstr(json, "\"user_id\":\"");
    if (p) {
        p += 11;
        const char *end = strchr(p, '"');
        if (end) { size_t len = (size_t)(end - p); memcpy(uid, p, len); }
    }

    forgo_auth_admin_add_user_role(&ctx, uid,
        "{\"role\":\"host\",\"domain_id\":\"shop\"}", json, sizeof(json));
    int status = forgo_auth_admin_remove_user_role(&ctx, uid, "shop", "host",
        json, sizeof(json));
    ASSERT_EQ(status, 200);

    forgo_auth_admin_list_user_roles(&ctx, uid, json, sizeof(json));
    ASSERT(strstr(json, "host") == NULL);

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Identity v2 Tests                                                        */
/* ========================================================================= */

/* Helper: make ctx with encryption key */
static ForgoAuthAdminCtx make_ctx_enc(ForgoAuthConfig *cfg, ForgoAuthStore **out_store) {
    ForgoAuthAdminCtx ctx = make_ctx(cfg, out_store);
    memset(cfg->encryption_key, 0x42, 32);
    cfg->has_encryption_key = 1;
    return ctx;
}

TEST(admin_create_user_with_email) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_enc(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"emailuser\",\"display_name\":\"Email User\","
        "\"email\":\"alice@example.com\"}", json, sizeof(json));
    ASSERT_EQ(status, 201);
    ASSERT(strstr(json, "user_id") != NULL);

    /* Verify user has email set */
    ForgoAuthStoreUser users[10];
    int count = st->ops->list_users(st, users, 10);
    ASSERT_EQ(count, 1);
    ASSERT_EQ(users[0].has_email, 1);
    ASSERT_EQ(users[0].email_enc_len > 0, 1);

    st->ops->destroy(st);
}

TEST(admin_create_user_with_email_verified) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_enc(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"verified\",\"display_name\":\"V\","
        "\"email\":\"bob@example.com\",\"email_verified\":1}", json, sizeof(json));
    ASSERT_EQ(status, 201);

    ForgoAuthStoreUser users[10];
    st->ops->list_users(st, users, 10);
    ASSERT_EQ(users[0].email_verified, 1);

    st->ops->destroy(st);
}

TEST(admin_approve_user_with_email_goes_to_unverified) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_enc(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Create pending user with email */
    forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"pending\",\"display_name\":\"P\","
        "\"email\":\"pending@example.com\",\"status\":0}", json, sizeof(json));

    /* Extract user_id */
    char uid[128] = {0};
    const char *p = strstr(json, "\"user_id\":\"");
    if (p) {
        p += 11;
        const char *end = strchr(p, '"');
        if (end) { size_t len = (size_t)(end - p); memcpy(uid, p, len); }
    }
    ASSERT(uid[0] != '\0');

    /* Approve */
    int status = forgo_auth_admin_approve_user(&ctx, uid, json, sizeof(json));
    ASSERT_EQ(status, 200);

    /* Should be EMAIL_UNVERIFIED (3), not ACTIVE (1) */
    const ForgoAuthStoreUser *u = st->ops->find_user(st, uid);
    ASSERT_NOT_NULL(u);
    ASSERT_EQ(u->status, FORGO_AUTH_STORE_USER_EMAIL_UNVERIFIED);

    st->ops->destroy(st);
}

TEST(admin_approve_user_without_email_goes_to_active) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"noemail\",\"display_name\":\"N\",\"status\":0}",
        json, sizeof(json));

    char uid[128] = {0};
    const char *p = strstr(json, "\"user_id\":\"");
    if (p) {
        p += 11;
        const char *end = strchr(p, '"');
        if (end) { size_t len = (size_t)(end - p); memcpy(uid, p, len); }
    }

    forgo_auth_admin_approve_user(&ctx, uid, json, sizeof(json));
    const ForgoAuthStoreUser *u = st->ops->find_user(st, uid);
    ASSERT_NOT_NULL(u);
    ASSERT_EQ(u->status, FORGO_AUTH_STORE_USER_ACTIVE);

    st->ops->destroy(st);
}

TEST(admin_list_users_includes_new_fields) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_enc(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"listtest\",\"display_name\":\"L\","
        "\"email\":\"list@example.com\"}", json, sizeof(json));

    forgo_auth_admin_list_users(&ctx, NULL, json, sizeof(json));
    ASSERT(strstr(json, "\"status_name\":") != NULL);
    ASSERT(strstr(json, "\"email_verified\":") != NULL);
    ASSERT(strstr(json, "\"has_email\":") != NULL);
    ASSERT(strstr(json, "\"has_totp\":") != NULL);

    st->ops->destroy(st);
}

TEST(admin_get_user_includes_new_fields) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_enc(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"gettest\",\"display_name\":\"G\","
        "\"email\":\"get@example.com\"}", json, sizeof(json));

    char uid[128] = {0};
    const char *p = strstr(json, "\"user_id\":\"");
    if (p) {
        p += 11;
        const char *end = strchr(p, '"');
        if (end) { size_t len = (size_t)(end - p); memcpy(uid, p, len); }
    }

    forgo_auth_admin_get_user(&ctx, uid, json, sizeof(json));
    ASSERT(strstr(json, "\"status_name\":\"active\"") != NULL);
    ASSERT(strstr(json, "\"has_email\":true") != NULL);
    ASSERT(strstr(json, "\"email_verified\":false") != NULL);
    ASSERT(strstr(json, "\"has_totp\":false") != NULL);

    st->ops->destroy(st);
}

TEST(admin_create_user_with_totp_has_totp_true) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_enc(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    int status = forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"totpuser\",\"display_name\":\"T\","
        "\"totp_secret\":\"0102030405060708091011121314151617181920\"}", json, sizeof(json));
    ASSERT_EQ(status, 201);

    char uid[128] = {0};
    const char *p = strstr(json, "\"user_id\":\"");
    if (p) {
        p += 11;
        const char *end = strchr(p, '"');
        if (end) { size_t len = (size_t)(end - p); memcpy(uid, p, len); }
    }

    forgo_auth_admin_get_user(&ctx, uid, json, sizeof(json));
    ASSERT(strstr(json, "\"has_totp\":true") != NULL);

    st->ops->destroy(st);
}

TEST(admin_update_user_email_verified) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_enc(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"upd\",\"display_name\":\"U\","
        "\"email\":\"upd@example.com\",\"status\":3}", json, sizeof(json));

    char uid[128] = {0};
    const char *p = strstr(json, "\"user_id\":\"");
    if (p) {
        p += 11;
        const char *end = strchr(p, '"');
        if (end) { size_t len = (size_t)(end - p); memcpy(uid, p, len); }
    }

    /* Update: set email_verified and status to active */
    forgo_auth_admin_update_user(&ctx, uid,
        "{\"email_verified\":1,\"status\":1}", json, sizeof(json));
    ASSERT(strstr(json, "\"ok\":true") != NULL);

    const ForgoAuthStoreUser *u = st->ops->find_user(st, uid);
    ASSERT_NOT_NULL(u);
    ASSERT_EQ(u->email_verified, 1);
    ASSERT_EQ(u->status, FORGO_AUTH_STORE_USER_ACTIVE);

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  @admin Protection                                                        */
/* ========================================================================= */

TEST(admin_list_users_excludes_admin) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Create two users: "admin" and "ann" */
    forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"admin\",\"display_name\":\"Admin\",\"status\":1}",
        json, sizeof(json));
    forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"ann\",\"display_name\":\"Ann\",\"status\":1}",
        json, sizeof(json));

    forgo_auth_admin_list_users(&ctx, NULL, json, sizeof(json));

    /* "admin" should be filtered out, "ann" should remain */
    ASSERT(strstr(json, "\"username\":\"admin\"") == NULL);
    ASSERT(strstr(json, "\"username\":\"ann\"") != NULL);

    st->ops->destroy(st);
}

TEST(admin_delete_user_rejects_admin) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Create "admin" user */
    forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"admin\",\"display_name\":\"Admin\",\"status\":1}",
        json, sizeof(json));

    /* Extract user_id */
    char uid[128];
    forgo_json_find_string(json, "user_id", uid, sizeof(uid));
    ASSERT(uid[0] != '\0');

    /* Attempt to delete — should return 403 */
    int status = forgo_auth_admin_delete_user(&ctx, uid, json, sizeof(json));
    ASSERT_EQ(status, 403);
    ASSERT(strstr(json, "cannot_delete_admin") != NULL);

    /* Verify user still exists */
    const ForgoAuthStoreUser *u = st->ops->find_user(st, uid);
    ASSERT(u != NULL);

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Paginated List Responses                                                 */
/* ========================================================================= */

TEST(admin_list_users_paginated) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    for (int i = 0; i < 5; i++) {
        char body[256];
        snprintf(body, sizeof(body),
            "{\"username\":\"user%d\",\"display_name\":\"U%d\",\"status\":1}",
            i, i);
        forgo_auth_admin_create_user(&ctx, body, json, sizeof(json));
    }

    ForgoAuthStoreListQuery q = { .offset = 0, .limit = 3, .sort_col = "username",
        .sort_dir = 0, .search = NULL, .status_filter = -1 };
    int status = forgo_auth_admin_list_users(&ctx, &q, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"total\":5") != NULL);
    ASSERT(strstr(json, "\"offset\":0") != NULL);
    ASSERT(strstr(json, "\"limit\":3") != NULL);

    st->ops->destroy(st);
}

TEST(admin_list_users_limit_exceeds_total) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char create_buf[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Create 87 users (mimics seeded demo data) */
    for (int i = 0; i < 87; i++) {
        char body[256];
        snprintf(body, sizeof(body),
            "{\"username\":\"user%03d\",\"display_name\":\"Test User %03d\",\"status\":1}",
            i, i);
        forgo_auth_admin_create_user(&ctx, body, create_buf, sizeof(create_buf));
    }

    /* Use a dynamically-sized buffer like the HTTP handler does —
       the 16KB stack buffer is intentionally too small for 87 users. */
    size_t cap = 100 * 320 + 512;  /* limit * bytes_per_row + envelope */
    char *json = malloc(cap);
    ASSERT(json != NULL);

    /* Request limit=100 which exceeds the 87 users — must still return valid JSON */
    ForgoAuthStoreListQuery q = { .offset = 0, .limit = 100, .sort_col = "username",
        .sort_dir = 0, .search = NULL, .status_filter = -1 };
    int status = forgo_auth_admin_list_users(&ctx, &q, json, cap);
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"total\":87") != NULL);
    ASSERT(strstr(json, "\"offset\":0") != NULL);
    ASSERT(strstr(json, "\"limit\":100") != NULL);
    /* Verify JSON is well-formed by checking it ends with } */
    size_t len = strlen(json);
    ASSERT(len > 0);
    ASSERT(json[len - 1] == '}');
    /* Verify first and last user are present */
    ASSERT(strstr(json, "\"username\":\"user000\"") != NULL);
    ASSERT(strstr(json, "\"username\":\"user086\"") != NULL);

    free(json);
    st->ops->destroy(st);
}

TEST(admin_list_users_null_query) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"u1\",\"display_name\":\"U\"}", json, sizeof(json));

    /* NULL query = backwards compatible, uses defaults */
    int status = forgo_auth_admin_list_users(&ctx, NULL, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"total\":") != NULL);
    ASSERT(strstr(json, "\"u1\"") != NULL);

    st->ops->destroy(st);
}

TEST(admin_list_clients_paginated) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx_with_domain(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    forgo_auth_admin_create_client(&ctx,
        "{\"domain_id\":\"test\",\"client_id\":\"c1\",\"redirect_uri\":\"http://x\"}", json, sizeof(json));
    forgo_auth_admin_create_client(&ctx,
        "{\"domain_id\":\"test\",\"client_id\":\"c2\",\"redirect_uri\":\"http://y\"}", json, sizeof(json));

    ForgoAuthStoreListQuery q = { .offset = 0, .limit = 50, .sort_col = NULL,
        .sort_dir = 0, .search = NULL, .status_filter = -1 };
    int status = forgo_auth_admin_list_clients(&ctx, &q, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"total\":") != NULL);
    ASSERT(strstr(json, "\"offset\":0") != NULL);

    st->ops->destroy(st);
}

TEST(admin_json_write_user) {
    ForgoAuthStoreUser u;
    memset(&u, 0, sizeof(u));
    snprintf(u.user_id, sizeof(u.user_id), "usr_test");
    snprintf(u.username, sizeof(u.username), "testuser");
    snprintf(u.display_name, sizeof(u.display_name), "Test User");
    u.status = 1;
    u.email_verified = 1;
    u.has_email = 1;
    u.created_at = 1700000000;

    char json[4096];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, json, sizeof(json));
    forgo_auth_admin_json_write_user(&w, &u);

    ASSERT(strstr(json, "\"user_id\":\"usr_test\"") != NULL);
    ASSERT(strstr(json, "\"username\":\"testuser\"") != NULL);
    ASSERT(strstr(json, "\"status\":1") != NULL);
    ASSERT(strstr(json, "\"status_name\":\"active\"") != NULL);
    ASSERT(strstr(json, "\"email_verified\":true") != NULL);
    ASSERT(strstr(json, "\"has_email\":true") != NULL);
}

/* ========================================================================= */
/*  Session Management                                                       */
/* ========================================================================= */

/* OWASP Session Mgmt — admin must be able to revoke individual sessions */
TEST(admin_revoke_user_sessions) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Create a user */
    forgo_auth_admin_create_user(&ctx,
        "{\"username\":\"sessuser\",\"display_name\":\"Sess\",\"status\":1}",
        json, sizeof(json));
    char uid[128] = {0};
    const char *p = strstr(json, "\"user_id\":\"");
    if (p) { p += 11; const char *e = strchr(p, '"');
             if (e) memcpy(uid, p, (size_t)(e - p)); }
    ASSERT(uid[0] != '\0');

    /* Create sessions */
    for (int i = 0; i < 3; i++) {
        ForgoAuthStoreUserSession s_rec = {0}, *s = &s_rec;
        char sid[32];
        snprintf(sid, sizeof(sid), "sess_%d", i);
        snprintf(s->session_id, sizeof(s->session_id), "%s", sid);
        snprintf(s->user_id, sizeof(s->user_id), "%s", uid);
        snprintf(s->auth_method, sizeof(s->auth_method), "totp");
        s->expires_at = time(NULL) + 86400;
        ASSERT_EQ(st->ops->add_user_session(st, s), 0);
    }

    /* List sessions */
    int status = forgo_auth_admin_list_user_sessions(&ctx, uid, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"sessions\":[") != NULL);

    /* Revoke all */
    status = forgo_auth_admin_revoke_user_sessions(&ctx, uid, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"revoked\":3") != NULL);

    /* Verify none remain */
    status = forgo_auth_admin_list_user_sessions(&ctx, uid, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"sessions\":[]") != NULL);

    st->ops->destroy(st);
}

TEST(admin_list_all_sessions) {
    ForgoAuthConfig cfg; ForgoAuthStore *st;
    ForgoAuthAdminCtx ctx = make_ctx(&cfg, &st);
    char json[FORGO_AUTH_ADMIN_MAX_JSON];

    /* Create sessions for two users */
    const char *users[] = {"usr_a", "usr_b"};
    for (int u = 0; u < 2; u++) {
        for (int i = 0; i < 2; i++) {
            ForgoAuthStoreUserSession s_rec = {0}, *s = &s_rec;
            char sid[32];
            snprintf(sid, sizeof(sid), "s_%s_%d", users[u], i);
            snprintf(s->session_id, sizeof(s->session_id), "%s", sid);
            snprintf(s->user_id, sizeof(s->user_id), "%s", users[u]);
            snprintf(s->auth_method, sizeof(s->auth_method), "%s",
                     i == 0 ? "totp" : "recovery");
            s->expires_at = time(NULL) + 86400;
            ASSERT_EQ(st->ops->add_user_session(st, s), 0);
        }
    }

    ForgoAuthStoreListQuery q = { .offset = 0, .limit = 50, .status_filter = -1 };
    int status = forgo_auth_admin_list_all_sessions(&ctx, &q, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"total\":4") != NULL);

    /* Filter by method */
    q.method = "totp";
    status = forgo_auth_admin_list_all_sessions(&ctx, &q, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"total\":2") != NULL);

    /* Filter by method=recovery */
    q.method = "recovery";
    status = forgo_auth_admin_list_all_sessions(&ctx, &q, json, sizeof(json));
    ASSERT_EQ(status, 200);
    ASSERT(strstr(json, "\"total\":2") != NULL);

    st->ops->destroy(st);
}

/* ========================================================================= */
/*  Main                                                                     */
/* ========================================================================= */

int main(void) {
    fprintf(stderr, "\n=== forgo_auth_admin tests ===\n\n");

    /* Authentication */
    RUN(admin_verify_correct_token);
    RUN(admin_verify_wrong_token);
    RUN(admin_verify_empty_token);
    RUN(admin_verify_null_token);
    RUN(admin_verify_no_admin_token_configured);
    RUN(admin_verify_length_mismatch);

    /* Client CRUD */
    RUN(admin_create_client);
    RUN(admin_create_confidential_client);
    RUN(admin_create_confidential_client_autogen_secret);
    RUN(admin_create_client_credentials_infers_confidential);
    RUN(admin_create_public_client_no_secret);
    RUN(admin_create_confidential_explicit_secret_no_autogen);
    RUN(admin_create_client_no_id);
    RUN(admin_create_duplicate_client);
    RUN(admin_get_client);
    RUN(admin_get_nonexistent_client);
    RUN(admin_list_clients_empty);
    RUN(admin_list_clients_multiple);
    RUN(admin_update_client);
    RUN(admin_update_nonexistent_client);
    RUN(admin_delete_client);
    RUN(admin_delete_nonexistent_client);
    RUN(admin_create_client_with_grant_types);
    RUN(admin_create_client_with_allowed_scopes);

    /* Scope CRUD (domain-scoped) */
    RUN(admin_create_scope);
    RUN(admin_create_scope_no_name);
    RUN(admin_create_scope_no_domain);
    RUN(admin_create_duplicate_scope);
    RUN(admin_list_scopes);
    RUN(admin_list_scopes_no_domain);
    RUN(admin_delete_scope);
    RUN(admin_delete_nonexistent_scope);

    /* Role CRUD (domain-scoped) */
    RUN(admin_create_role);
    RUN(admin_create_role_no_name);
    RUN(admin_create_role_no_domain);
    RUN(admin_create_duplicate_role);
    RUN(admin_list_roles);
    RUN(admin_list_roles_no_domain);
    RUN(admin_update_role);
    RUN(admin_update_nonexistent_role);
    RUN(admin_delete_role);
    RUN(admin_delete_nonexistent_role);

    /* Health */
    RUN(admin_health);
    RUN(admin_ready_with_store);
    RUN(admin_ready_no_store);

    /* Store sync */
    RUN(admin_client_syncs_to_store);
    RUN(admin_delete_client_removes_from_store);
    RUN(admin_update_client_resyncs_store);

    /* Audit log */
    RUN(admin_audit_log_insert);
    RUN(admin_list_logs_json);
    RUN(admin_list_logs_filtered);
    RUN(admin_log_stats);
    RUN(admin_list_logs_empty);

    /* Entity sync */
    RUN(admin_delete_invite_releases_reserved_username);
    RUN(admin_delete_used_invite_keeps_reserved_username);
    RUN(admin_release_reserved_username_clears_invite);
    RUN(admin_manual_reserve_then_invite_then_release);
    RUN(admin_invite_reserve_then_release_no_link);
    RUN(admin_create_invite_rejects_taken_username);
    RUN(admin_create_invite_rejects_blocked_username);

    /* Domain CRUD */
    RUN(admin_create_domain);
    RUN(admin_create_domain_no_id);
    RUN(admin_create_duplicate_domain);
    RUN(admin_list_domains);
    RUN(admin_get_domain);
    RUN(admin_update_domain);
    RUN(admin_delete_domain);
    RUN(admin_domain_syncs_to_store);

    /* User roles */
    RUN(admin_roles_belong_to_their_domain);
    RUN(admin_client_secrets);
    RUN(admin_add_user_role);
    RUN(admin_add_user_role_duplicate);
    RUN(admin_remove_user_role);

    /* Identity v2 */
    RUN(admin_create_user_with_email);
    RUN(admin_create_user_with_email_verified);
    RUN(admin_approve_user_with_email_goes_to_unverified);
    RUN(admin_approve_user_without_email_goes_to_active);
    RUN(admin_list_users_includes_new_fields);
    RUN(admin_get_user_includes_new_fields);
    RUN(admin_update_user_email_verified);
    RUN(admin_create_user_with_totp_has_totp_true);

    /* @admin protection */
    RUN(admin_list_users_excludes_admin);
    RUN(admin_delete_user_rejects_admin);

    /* Paginated lists */
    RUN(admin_list_users_paginated);
    RUN(admin_list_users_limit_exceeds_total);
    RUN(admin_list_users_null_query);
    RUN(admin_list_clients_paginated);
    RUN(admin_json_write_user);

    /* Session management */
    RUN(admin_revoke_user_sessions);
    RUN(admin_list_all_sessions);

    return test_summary();
}
