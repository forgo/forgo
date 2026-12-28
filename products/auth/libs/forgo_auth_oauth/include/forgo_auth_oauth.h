/*
    forgo_auth_oauth.h
    -------------
    HTTP-agnostic OAuth 2.0 authorization server library.

    Supports only modern best-practice flows:
    - Authorization Code + PKCE (S256 only, RFC 7636)
    - Device Authorization Grant (RFC 8628)
    - Client Credentials Grant
    - Refresh Token Grant
    - EdDSA (Ed25519) JWT signing (RFC 8037)
    - Token Revocation (RFC 7009)
    - Token Introspection (RFC 7662)

    The library receives parsed request parameters as C structs and returns
    response structs. It knows nothing about HTTP -- the caller (e.g. forgo-auth-server)
    handles transport.

    Storage is pluggable via ForgoAuthStore (forgo_auth_store.h vtable). It is all that
    servers behind one address have to share.
*/

#ifndef FORGO_AUTH_OAUTH_H
#define FORGO_AUTH_OAUTH_H

#include "forgo_crypto.h"

#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* ---- Forward declarations ---- */

typedef struct ForgoAuthStore ForgoAuthStore;

/* ---- Constants ---- */

#define FORGO_AUTH_OAUTH_ALG_EDDSA 2

/* Backwards compatibility - old constants map to EdDSA */
#define FORGO_AUTH_OAUTH_ALG_RS256 FORGO_AUTH_OAUTH_ALG_EDDSA
#define FORGO_AUTH_OAUTH_ALG_ES256 FORGO_AUTH_OAUTH_ALG_EDDSA

#define FORGO_AUTH_OAUTH_MAX_TOKEN 4096
#define FORGO_AUTH_OAUTH_MAX_CODE 512
#define FORGO_AUTH_OAUTH_MAX_ID 128
#define FORGO_AUTH_OAUTH_MAX_SECRET 128
#define FORGO_AUTH_OAUTH_MAX_SCOPE 256
#define FORGO_AUTH_OAUTH_MAX_URI 1024
#define FORGO_AUTH_OAUTH_MAX_JSON 8192
#define FORGO_AUTH_OAUTH_MAX_USER_CODE 10 /* XXXX-XXXX */
#define FORGO_AUTH_OAUTH_MAX_ROLE 128

/* Error codes (returned by forgo_auth_oauth_* functions) */
#define FORGO_AUTH_OAUTH_OK 0
#define FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST -1
#define FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT -2
#define FORGO_AUTH_OAUTH_ERR_INVALID_GRANT -3
#define FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED -4
#define FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE -5
#define FORGO_AUTH_OAUTH_ERR_SLOW_DOWN -6
#define FORGO_AUTH_OAUTH_ERR_PENDING -7
#define FORGO_AUTH_OAUTH_ERR_EXPIRED -8
#define FORGO_AUTH_OAUTH_ERR_INTERNAL -9
#define FORGO_AUTH_OAUTH_ERR_ACCESS_DENIED -10

/* OAuth error strings (for JSON responses) */
const char *forgo_auth_oauth_error_string(int err);

/* ---- Configuration ---- */

typedef struct {
  const char *issuer;           /* e.g. "https://auth.example.com"   */
  const char *privkey_pem_path; /* PEM file path, NULL = auto-gen    */
  int signing_alg;          /* FORGO_AUTH_OAUTH_ALG_EDDSA (only supported)    */
  int access_token_ttl;     /* seconds, default 3600             */
  int auth_code_ttl;        /* seconds, default 600              */
  int device_code_ttl;      /* seconds, default 1800             */
  int device_poll_interval; /* seconds, default 5                */
  int refresh_token_ttl;    /* seconds, default 2592000 (30d)   */
  ForgoAuthStore *store;    /* external store, NULL = internal   */
} ForgoAuthOAuthConfig;

/* ---- Opaque server handle ---- */

typedef struct ForgoAuthOAuthServer ForgoAuthOAuthServer;

/* ---- Lifecycle ---- */

ForgoAuthOAuthServer *forgo_auth_oauth_create(const ForgoAuthOAuthConfig *cfg);

/* Use the lifetimes and poll interval of cfg from now on, and nothing else of
   it. What was given out keeps its own. */
void forgo_auth_oauth_set_lifetimes(ForgoAuthOAuthServer *srv,
                                    const ForgoAuthOAuthConfig *cfg);
void forgo_auth_oauth_destroy(ForgoAuthOAuthServer *srv);

/* ---- Client Registration ---- */

int forgo_auth_oauth_add_client(
    ForgoAuthOAuthServer *srv, const char *client_id,
    const char *client_secret, /* NULL for public clients */
    const char *redirect_uri,  /* NULL for non-redirect clients */
    int confidential);

/* Extended client registration with grant types and scopes */
int forgo_auth_oauth_add_client_ext(ForgoAuthOAuthServer *srv,
                                    const char *client_id,
                                    const char *client_secret,
                                    const char *redirect_uri, int confidential,
                                    int grant_types, const char *allowed_scopes,
                                    const char *default_role);

/* Remove a client */
int forgo_auth_oauth_remove_client(ForgoAuthOAuthServer *srv,
                                   const char *client_id);

/* ---- Request / Response Types ---- */

/* Token endpoint request (covers all grant types) */
typedef struct {
  const char *grant_type;
  const char *client_id;
  const char *client_secret;
  const char *code;
  const char *redirect_uri;
  const char *code_verifier;
  const char *scope;
  const char *device_code;
  const char *refresh_token; /* for refresh_token grant */
  /* Token exchange (RFC 8693) */
  const char *subject_token;
  const char *subject_token_type;
  const char *actor_token;
  const char *actor_token_type;
  const char *audience;
  const char *resource;
  const char *requested_token_type;
} ForgoAuthOAuthTokenRequest;

/* Token endpoint response */
typedef struct {
  char access_token[FORGO_AUTH_OAUTH_MAX_TOKEN];
  char token_type[16];
  int expires_in;
  char scope[FORGO_AUTH_OAUTH_MAX_SCOPE];
  char refresh_token[FORGO_AUTH_OAUTH_MAX_CODE]; /* returned for code/device
                                                    grants */
  char id_token[FORGO_AUTH_OAUTH_MAX_TOKEN];     /* OIDC id_token (when openid
                                                    scope) */
  char issued_token_type[128]; /* RFC 8693: token type of issued token */
  /* Error fields (set when return code != FORGO_AUTH_OAUTH_OK) */
  char error[64];
  char error_description[256];
} ForgoAuthOAuthTokenResponse;

/* Authorization endpoint request */
typedef struct {
  const char *response_type;
  const char *client_id;
  const char *redirect_uri;
  const char *scope;
  const char *state;
  const char *code_challenge;
  const char *code_challenge_method;
  const char *nonce;   /* OIDC, optional: comes back in the id_token */
  const char *user_id; /* the user who answered. Required to authorize */
  int denied;          /* the answer was no */
} ForgoAuthOAuthAuthzRequest;

/* Authorization endpoint response */
typedef struct {
  char code[FORGO_AUTH_OAUTH_MAX_CODE];
  char redirect_to[FORGO_AUTH_OAUTH_MAX_URI];
  char scope[FORGO_AUTH_OAUTH_MAX_SCOPE]; /* what the user can agree to */
  char error[64];
  char error_description[256];
} ForgoAuthOAuthAuthzResponse;

/* Device authorization request */
typedef struct {
  const char *client_id;
  const char *client_secret; /* for a client that has one */
  const char *scope;
} ForgoAuthOAuthDeviceRequest;

/* Device authorization response */
typedef struct {
  char device_code[FORGO_AUTH_OAUTH_MAX_CODE];
  char user_code[FORGO_AUTH_OAUTH_MAX_USER_CODE];
  char verification_uri[FORGO_AUTH_OAUTH_MAX_URI];
  int expires_in;
  int interval;
  char error[64];
} ForgoAuthOAuthDeviceResponse;

/* ---- Endpoint Handlers ---- */

/* Whether a request may be shown to the user for approval: the client, its
   redirect URI, scope and PKCE challenge, and with a user_id, whether that user
   is let in. resp->scope is then what the user's roles give. On failure, tell the user: the
   redirect URI can't be trusted. */
int forgo_auth_oauth_check_authorize(ForgoAuthOAuthServer *srv,
                                     const ForgoAuthOAuthAuthzRequest *req,
                                     ForgoAuthOAuthAuthzResponse *resp);

/* The user's answer: an authorization code, or with req->denied an error, for
   resp->redirect_to. Checks all of it again. */
int forgo_auth_oauth_authorize(ForgoAuthOAuthServer *srv,
                               const ForgoAuthOAuthAuthzRequest *req,
                               ForgoAuthOAuthAuthzResponse *resp);

/* Token endpoint: dispatches by grant_type. */
int forgo_auth_oauth_token(ForgoAuthOAuthServer *srv,
                           const ForgoAuthOAuthTokenRequest *req,
                           ForgoAuthOAuthTokenResponse *resp);

/* Device authorization: issue device_code + user_code. */
int forgo_auth_oauth_device_authorize(ForgoAuthOAuthServer *srv,
                                      const ForgoAuthOAuthDeviceRequest *req,
                                      ForgoAuthOAuthDeviceResponse *resp);

/* Which of the wanted scopes the client may have for this user. */
int forgo_auth_oauth_user_scope(ForgoAuthOAuthServer *srv,
                                const char *client_id, const char *user_id,
                                const char *wanted, char *out, size_t cap);

/* Approve a device code by user_code, for the user who is logged in and was
   shown the client and this scope. The device gets no more than that, also if
   the user is given more later. shown may be NULL for all it asked for. */
int forgo_auth_oauth_device_approve(ForgoAuthOAuthServer *srv,
                                    const char *user_code, const char *user_id,
                                    const char *shown);

/* ---- Token Revocation (RFC 7009) ---- */

/*
 * Revoke a token of this client. A refresh token takes its whole family (the
 * tokens it was rotated from and to) with it. token_type_hint is optional and
 * only a hint. A token that is unknown, or another client's, is not an error
 * (RFC 7009). Returns FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT if the client isn't
 * who it says, and FORGO_AUTH_OAUTH_ERR_INTERNAL if it couldn't be saved.
 */
int forgo_auth_oauth_revoke(ForgoAuthOAuthServer *srv, const char *token,
                            const char *token_type_hint, const char *client_id,
                            const char *client_secret);

/* ---- Token Introspection (RFC 7662) ---- */

/*
 * Introspect a token. Writes JSON response to json_out.
 * Returns the number of bytes written.
 */
int forgo_auth_oauth_introspect(ForgoAuthOAuthServer *srv, const char *token,
                                char *json_out, size_t cap);

/* ---- Userinfo (OIDC) ---- */

/*
 * Return userinfo JSON from a Bearer token.
 * Decodes JWT, looks up user in store, returns claims.
 * Returns bytes written, or -1 on error, or
 * FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE for a token without the scope openid.
 */
int forgo_auth_oauth_userinfo(ForgoAuthOAuthServer *srv, const char *token,
                              char *json_out, size_t cap);

/* ---- Discovery & JWKS ---- */

int forgo_auth_oauth_discovery_json(ForgoAuthOAuthServer *srv, char *buf,
                                    size_t cap);
int forgo_auth_oauth_oidc_discovery_json(ForgoAuthOAuthServer *srv, char *buf,
                                         size_t cap);
int forgo_auth_oauth_jwks_json(ForgoAuthOAuthServer *srv, char *buf,
                               size_t cap);

/* ---- Store access (for admin API) ---- */

ForgoAuthStore *forgo_auth_oauth_get_store(ForgoAuthOAuthServer *srv);

/* ---- Signing Keys ---- */

#define FORGO_AUTH_OAUTH_MAX_KEYS 4

/* One key signs. The others only verify what they signed before. */
typedef struct {
  ForgoEd25519Key key;
  int active;
  time_t created_at;
} ForgoAuthOAuthKey;

/* The key ID of a key: 16 hex digits of its public part's hash. */
void forgo_auth_oauth_key_id(const ForgoEd25519Key *key, char kid[17]);

/* Use these keys, and no others. Exactly one must be active. Returns 0, or -1
   and changes nothing. */
int forgo_auth_oauth_set_keys(ForgoAuthOAuthServer *srv,
                              const ForgoAuthOAuthKey *keys, int n);

/* The keys in use. Returns their number. */
int forgo_auth_oauth_get_keys(
    const ForgoAuthOAuthServer *srv,
    ForgoAuthOAuthKey keys[FORGO_AUTH_OAUTH_MAX_KEYS]);

/*
 * Make a new key and sign with it. The one until now only verifies.
 * Returns the new key's ID, or NULL if there are as many as there can be.
 */
const char *forgo_auth_oauth_rotate_signing_key(ForgoAuthOAuthServer *srv);

/*
 * Forget a key that only verifies: what it signed isn't valid any more.
 * Returns 0, or -1 if there is none such.
 */
int forgo_auth_oauth_retire_signing_key(ForgoAuthOAuthServer *srv,
                                        const char *kid);

/*
 * Write key inventory as JSON (KIDs, statuses, created_at — no secrets).
 * Returns bytes written.
 */
int forgo_auth_oauth_key_info_json(ForgoAuthOAuthServer *srv, char *buf,
                                   size_t cap);

#endif /* FORGO_AUTH_OAUTH_H */
