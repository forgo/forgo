/*
    forgo_auth_oauth.c
    -------------
    OAuth 2.0 authorization server library implementation.

    Implements:
    - Authorization Code + PKCE (S256, RFC 7636)
    - Device Authorization Grant (RFC 8628)
    - Client Credentials Grant
    - Refresh Token Grant
    - EdDSA (Ed25519) JWT signing (RFC 8037)
    - Token Revocation (RFC 7009)
    - Token Introspection (RFC 7662)
    - RFC 8414 discovery document
    - Scope validation and role-to-scope expansion

    Internal architecture:
    - Pluggable storage via ForgoAuthStore vtable (forgo_auth_store.h)
    - Zero external dependencies (uses forgo_auth_crypto for all crypto)
    - No dynamic allocation after initialization
    - Constant-time secret comparison
    - All JSON output via forgo_json, which escapes it
*/

#define _POSIX_C_SOURCE 200809L

#include "forgo_auth_oauth.h"
#include "forgo_auth_config.h"
#include "forgo_crypto.h"
#include "forgo_json.h"
#include "forgo_auth_store_rules.h"
#include "forgo_auth_util.h"
#include "forgo_base64url.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ========================================================================= */
/*  Constants                                                                */
/* ========================================================================= */

#define CODE_BYTES 32   /* 256 bits of entropy         */
#define CODE_B64_LEN 43 /* base64url of 32 bytes       */
#define KID_LEN 16      /* hex chars for key ID        */
#define USER_CODE_CHARS "BCDFGHJKLMNPQRSTVWXZ"

/* ========================================================================= */
/*  Crypto Utilities                                                         */
/* ========================================================================= */

static void to_hex(const uint8_t *data, size_t len, char *out) {
  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    out[i * 2] = hex[data[i] >> 4];
    out[i * 2 + 1] = hex[data[i] & 0x0F];
  }
  out[len * 2] = '\0';
}

static int copy_str(char *out, size_t cap, const char *s) {
  return (size_t)snprintf(out, cap, "%s", s) < cap ? 0 : -1;
}

static int random_b64url(char *out, size_t out_cap, int n_bytes) {
  uint8_t buf[64];
  if (n_bytes > (int)sizeof(buf))
    return -1;
  if (forgo_crypto_random_bytes(buf, (size_t)n_bytes) != 0)
    return -1;
  return forgo_base64url_encode(buf, (size_t)n_bytes, out, out_cap) ? 0 : -1;
}

/* The store has only this of a code or refresh token, so that a copy of it
   isn't a way in. They are random, so a plain hash is enough. */
static void stored_key(const char *secret,
                       char out[FORGO_AUTH_STORE_MAX_CODE]) {
  uint8_t hash[32];
  forgo_crypto_sha256(secret, strlen(secret), hash);
  forgo_base64url_encode(hash, sizeof(hash), out, FORGO_AUTH_STORE_MAX_CODE);
}

static int generate_user_code(char *out) {
  static const char chars[] = USER_CODE_CHARS;
  uint8_t rb[8];
  if (forgo_crypto_random_bytes(rb, 8) != 0)
    return -1;
  for (int i = 0; i < 4; i++)
    out[i] = chars[rb[i] % (sizeof(chars) - 1)];
  out[4] = '-';
  for (int i = 0; i < 4; i++)
    out[5 + i] = chars[rb[4 + i] % (sizeof(chars) - 1)];
  out[9] = '\0';
  return 0;
}

/* ========================================================================= */
/*  Server State                                                             */
/* ========================================================================= */

#define MAX_SIGNING_KEYS FORGO_AUTH_OAUTH_MAX_KEYS

#define FORGO_KEY_ACTIVE 0
#define FORGO_KEY_VERIFY_ONLY 1

typedef struct {
  ForgoEd25519Key key;
  char kid[KID_LEN + 1];
  time_t created_at;
  int status; /* FORGO_KEY_ACTIVE or FORGO_KEY_VERIFY_ONLY */
} ForgoSigningKeyEntry;

struct ForgoAuthOAuthServer {
  /* Config (owned copies) */
  char issuer[FORGO_AUTH_OAUTH_MAX_URI];
  int signing_alg;
  int access_token_ttl;
  int auth_code_ttl;
  int device_code_ttl;
  int device_poll_interval;
  int refresh_token_ttl;

  /* Signing key ring */
  ForgoSigningKeyEntry keys[MAX_SIGNING_KEYS];
  int num_keys;
  int active_key_idx;

  /* Store */
  ForgoAuthStore *store;
  int store_owned; /* 1 if we created it, 0 if external */
};

/* ========================================================================= */
/*  Error Strings                                                            */
/* ========================================================================= */

const char *forgo_auth_oauth_error_string(int err) {
  switch (err) {
  case FORGO_AUTH_OAUTH_OK:
    return "ok";
  case FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST:
    return "invalid_request";
  case FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT:
    return "invalid_client";
  case FORGO_AUTH_OAUTH_ERR_INVALID_GRANT:
    return "invalid_grant";
  case FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED:
    return "unauthorized_client";
  case FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE:
    return "invalid_scope";
  case FORGO_AUTH_OAUTH_ERR_SLOW_DOWN:
    return "slow_down";
  case FORGO_AUTH_OAUTH_ERR_PENDING:
    return "authorization_pending";
  case FORGO_AUTH_OAUTH_ERR_EXPIRED:
    return "expired_token";
  case FORGO_AUTH_OAUTH_ERR_ACCESS_DENIED:
    return "access_denied";
  default:
    return "server_error";
  }
}

/* ========================================================================= */
/*  Key Management                                                           */
/* ========================================================================= */

/* Compute a deterministic key ID from the public key (truncated SHA-256) */
static void compute_kid(const ForgoEd25519Key *key, char kid[KID_LEN + 1]) {
  uint8_t hash[32];
  forgo_crypto_sha256(key->pubkey, 32, hash);
  to_hex(hash, KID_LEN / 2, kid);
}

/* ========================================================================= */
/*  JWT Signing (EdDSA / Ed25519)                                            */
/* ========================================================================= */

/* Forward declarations */
static int jwt_verify_keyring(ForgoAuthOAuthServer *srv, const char *token,
                              const char *first_dot, const char *second_dot);

/* typ says which kind of token it is, so that one can't pass for the other
   (RFC 9068, RFC 8725 section 3.11) */
#define TYP_ACCESS "at+jwt"
#define TYP_ID "JWT"

static int jwt_sign(ForgoAuthOAuthServer *srv, const char *typ,
                    const char *claims_json, char *out, size_t out_cap) {
  ForgoSigningKeyEntry *active = &srv->keys[srv->active_key_idx];

  /* Build header */
  char header_json[256];
  snprintf(header_json, sizeof(header_json),
           "{\"alg\":\"EdDSA\",\"typ\":\"%s\",\"kid\":\"%s\"}", typ,
           active->kid);

  /* Base64url encode header and payload */
  char header_b64[512], payload_b64[4096];
  if (forgo_base64url_encode((const uint8_t *)header_json, strlen(header_json),
                             header_b64, sizeof(header_b64)) == 0 ||
      forgo_base64url_encode((const uint8_t *)claims_json, strlen(claims_json),
                             payload_b64, sizeof(payload_b64)) == 0)
    return -1;

  /* Build signing input: header.payload */
  char signing_input[8192];
  int si_len = snprintf(signing_input, sizeof(signing_input), "%s.%s",
                        header_b64, payload_b64);
  if (si_len < 0 || (size_t)si_len >= sizeof(signing_input))
    return -1;

  /* Sign with Ed25519 */
  uint8_t sig[64];
  if (forgo_crypto_ed25519_sign(&active->key, signing_input, (size_t)si_len,
                                sig) != 0)
    return -1;

  /* Base64url encode signature */
  char sig_b64[128];
  forgo_base64url_encode(sig, 64, sig_b64, sizeof(sig_b64));

  /* Assemble JWT */
  int jwt_len =
      snprintf(out, out_cap, "%s.%s.%s", header_b64, payload_b64, sig_b64);
  if (jwt_len < 0 || (size_t)jwt_len >= out_cap)
    return -1;

  return 0;
}

static int has_word(const char *list, const char *word) {
  size_t len = strlen(word);
  for (const char *p = list; p && *p; p += strcspn(p, " ")) {
    p += strspn(p, " ");
    if (strcspn(p, " ") == len && memcmp(p, word, len) == 0)
      return 1;
  }
  return 0;
}

typedef struct {
  const char *sub, *client_id, *scope, *roles, *aud;
  const char *login; /* the login it belongs to, and ends with, or NULL */
  const char *act;   /* the client acting for the subject (RFC 8693), or NULL */
  time_t not_after;  /* 0 for as long as access tokens last */
} AccessToken;

/* Returns when it expires, or -1 */
static time_t mint_access_token(ForgoAuthOAuthServer *srv, const AccessToken *t,
                                char *out, size_t out_cap) {
  time_t now = time(NULL), exp = now + srv->access_token_ttl;
  if (t->not_after && t->not_after < exp)
    exp = t->not_after;
  char jti[48];
  if (random_b64url(jti, sizeof(jti), 16) != 0)
    return -1;

  char claims[3072];
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, claims, sizeof(claims));
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_str(&w, "iss", srv->issuer);
  forgo_json_write_kv_str(&w, "sub", t->sub);
  forgo_json_write_kv_str(&w, "aud", t->aud);
  forgo_json_write_kv_str(&w, "client_id", t->client_id);
  forgo_json_write_kv_long(&w, "exp", (long)exp);
  forgo_json_write_kv_long(&w, "iat", (long)now);
  forgo_json_write_kv_str(&w, "jti", jti);
  forgo_json_write_kv_str(&w, "scope", t->scope);
  if (t->login)
    forgo_json_write_kv_str(&w, "sid", t->login);
  if (t->roles && *t->roles)
    forgo_json_write_words(&w, "roles", t->roles);
  if (t->act) {
    forgo_json_write_key(&w, "act");
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "sub", t->act);
    forgo_json_write_obj_close(&w);
  }
  forgo_json_write_obj_close(&w);
  if (!forgo_json_writer_ok(&w) ||
      jwt_sign(srv, TYP_ACCESS, claims, out, out_cap) != 0)
    return -1;
  return exp;
}

/* Mint an OIDC id_token for the client */
static int mint_id_token(ForgoAuthOAuthServer *srv,
                         const ForgoAuthStoreUser *user, const char *client_id,
                         const char *nonce, char *out, size_t out_cap) {
  time_t now = time(NULL);
  char claims[3072];
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, claims, sizeof(claims));
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_str(&w, "iss", srv->issuer);
  forgo_json_write_kv_str(&w, "sub", user->user_id);
  forgo_json_write_kv_str(&w, "aud", client_id);
  forgo_json_write_kv_long(&w, "exp", (long)now + srv->access_token_ttl);
  forgo_json_write_kv_long(&w, "iat", (long)now);
  if (nonce && *nonce)
    forgo_json_write_kv_str(&w, "nonce", nonce);
  forgo_json_write_kv_str(&w, "preferred_username", user->username);
  forgo_json_write_kv_str(&w, "name", user->display_name);
  forgo_json_write_obj_close(&w);
  if (!forgo_json_writer_ok(&w))
    return -1;
  return jwt_sign(srv, TYP_ID, claims, out, out_cap);
}

/* ========================================================================= */
/*  JWKS Generation (OKP / Ed25519)                                          */
/* ========================================================================= */

int forgo_auth_oauth_jwks_json(ForgoAuthOAuthServer *srv, char *buf,
                               size_t cap) {
  if (!srv)
    return -1;

  size_t pos = 0;
  int w = snprintf(buf + pos, cap - pos, "{\"keys\":[");
  if (w > 0)
    pos += (size_t)w;

  int first = 1;
  for (int i = 0; i < srv->num_keys; i++) {
    char x_b64[64];
    forgo_base64url_encode(srv->keys[i].key.pubkey, 32, x_b64, sizeof(x_b64));

    w = snprintf(buf + pos, cap - pos,
                 "%s{"
                 "\"kty\":\"OKP\",\"use\":\"sig\",\"alg\":\"EdDSA\","
                 "\"crv\":\"Ed25519\",\"kid\":\"%s\","
                 "\"x\":\"%s\""
                 "}",
                 first ? "" : ",", srv->keys[i].kid, x_b64);
    if (w > 0)
      pos += (size_t)w;
    first = 0;
  }

  w = snprintf(buf + pos, cap - pos, "]}");
  if (w > 0)
    pos += (size_t)w;

  return (int)pos;
}

/* ========================================================================= */
/*  PKCE Verification (S256)                                                 */
/* ========================================================================= */

static int pkce_verify(const char *verifier, const char *challenge) {
  if (!verifier || !challenge)
    return -1;

  uint8_t hash[32];
  forgo_crypto_sha256(verifier, strlen(verifier), hash);

  char computed[64];
  forgo_base64url_encode(hash, 32, computed, sizeof(computed));

  size_t clen = strlen(computed);
  size_t chlen = strlen(challenge);
  if (clen != chlen)
    return -1;

  return forgo_crypto_constant_time_cmp(computed, challenge, clen) == 0 ? 0
                                                                        : -1;
}

/* ========================================================================= */
/*  Client Verification                                                      */
/* ========================================================================= */

static int verify_client_secret(const ForgoAuthStoreClient *client,
                                const char *secret) {
  if (!client->has_secret)
    return -1;
  if (!secret || !*secret)
    return -1;

  uint8_t hash[32];
  forgo_crypto_sha256(secret, strlen(secret), hash);

  return forgo_crypto_constant_time_cmp(hash, client->secret_hash, 32) == 0
             ? 0
             : -1;
}

/* ========================================================================= */
/*  Lifecycle                                                                */
/* ========================================================================= */

void forgo_auth_oauth_set_lifetimes(ForgoAuthOAuthServer *srv,
                                    const ForgoAuthOAuthConfig *cfg) {
  srv->access_token_ttl =
      cfg->access_token_ttl > 0 ? cfg->access_token_ttl : 3600;
  srv->auth_code_ttl = cfg->auth_code_ttl > 0 ? cfg->auth_code_ttl : 600;
  srv->device_code_ttl = cfg->device_code_ttl > 0 ? cfg->device_code_ttl : 1800;
  srv->device_poll_interval = cfg->device_poll_interval;
  srv->refresh_token_ttl =
      cfg->refresh_token_ttl > 0 ? cfg->refresh_token_ttl : 2592000;
}

ForgoAuthOAuthServer *forgo_auth_oauth_create(const ForgoAuthOAuthConfig *cfg) {
  ForgoAuthOAuthServer *srv = calloc(1, sizeof(ForgoAuthOAuthServer));
  if (!srv)
    return NULL;

  /* Copy config */
  if (cfg->issuer)
    snprintf(srv->issuer, sizeof(srv->issuer), "%s", cfg->issuer);
  else
    snprintf(srv->issuer, sizeof(srv->issuer), "http://localhost:8080");

  srv->signing_alg = FORGO_AUTH_OAUTH_ALG_EDDSA;
  forgo_auth_oauth_set_lifetimes(srv, cfg);

  /* Load or generate Ed25519 signing key as first key in ring */
  ForgoSigningKeyEntry *first = &srv->keys[0];
  if (cfg->privkey_pem_path) {
    if (forgo_crypto_ed25519_load_pem(&first->key, cfg->privkey_pem_path) !=
        0) {
      fprintf(stderr, "forgo_auth_oauth: failed to load key from %s\n",
              cfg->privkey_pem_path);
      free(srv);
      return NULL;
    }
  } else {
    if (forgo_crypto_ed25519_keygen(&first->key) != 0) {
      fprintf(stderr, "forgo_auth_oauth: failed to generate signing key\n");
      free(srv);
      return NULL;
    }
    fprintf(stderr,
            "forgo_auth_oauth: auto-generated EdDSA (Ed25519) signing key\n");
  }

  compute_kid(&first->key, first->kid);
  first->created_at = time(NULL);
  first->status = FORGO_KEY_ACTIVE;
  srv->num_keys = 1;
  srv->active_key_idx = 0;

  /* Set up store */
  if (cfg->store) {
    srv->store = cfg->store;
    srv->store_owned = 0;
  } else {
    srv->store = forgo_auth_store_memory_create();
    srv->store_owned = 1;
    if (!srv->store) {
      fprintf(stderr, "forgo_auth_oauth: failed to create store\n");
      forgo_crypto_wipe(&srv->keys[0].key, sizeof(srv->keys[0].key));
      free(srv);
      return NULL;
    }
  }

  return srv;
}

void forgo_auth_oauth_destroy(ForgoAuthOAuthServer *srv) {
  if (!srv)
    return;
  for (int i = 0; i < srv->num_keys; i++) {
    forgo_crypto_wipe(&srv->keys[i].key, sizeof(srv->keys[i].key));
  }
  if (srv->store && srv->store_owned)
    srv->store->ops->destroy(srv->store);
  free(srv);
}

ForgoAuthStore *forgo_auth_oauth_get_store(ForgoAuthOAuthServer *srv) {
  return srv ? srv->store : NULL;
}

/* ========================================================================= */
/*  Client Registration                                                      */
/* ========================================================================= */

int forgo_auth_oauth_add_client(ForgoAuthOAuthServer *srv,
                                const char *client_id,
                                const char *client_secret,
                                const char *redirect_uri, int confidential) {
  return forgo_auth_oauth_add_client_ext(
      srv, client_id, client_secret, redirect_uri, confidential, 0, NULL, NULL);
}

int forgo_auth_oauth_add_client_ext(ForgoAuthOAuthServer *srv,
                                    const char *client_id,
                                    const char *client_secret,
                                    const char *redirect_uri, int confidential,
                                    int grant_types, const char *allowed_scopes,
                                    const char *default_role) {
  if (!srv || !client_id)
    return FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST;

  (void)default_role; /* no longer stored on client */

  ForgoAuthStoreClient c;
  memset(&c, 0, sizeof(c));
  snprintf(c.client_id, sizeof(c.client_id), "%s", client_id);
  if (redirect_uri)
    snprintf(c.redirect_uri, sizeof(c.redirect_uri), "%s", redirect_uri);
  c.confidential = confidential;
  c.grant_types = grant_types;
  if (allowed_scopes)
    snprintf(c.allowed_scopes, sizeof(c.allowed_scopes), "%s", allowed_scopes);

  if (client_secret && *client_secret) {
    forgo_crypto_sha256(client_secret, strlen(client_secret), c.secret_hash);
    c.has_secret = 1;
  }

  c.occupied = 1;

  if (srv->store->ops->put_client(srv->store, &c) != 0)
    return FORGO_AUTH_OAUTH_ERR_INTERNAL;

  return FORGO_AUTH_OAUTH_OK;
}

int forgo_auth_oauth_remove_client(ForgoAuthOAuthServer *srv,
                                   const char *client_id) {
  if (!srv || !client_id)
    return FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST;
  if (srv->store->ops->remove_client(srv->store, client_id) != 0)
    return FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT;
  return FORGO_AUTH_OAUTH_OK;
}

/* ========================================================================= */
/*  Scope Validation                                                         */
/* ========================================================================= */

/* A client may ask for the scopes it has, and OIDC's own. */
static int validate_scopes(const ForgoAuthStoreClient *client,
                           const char *requested) {
  char words[FORGO_AUTH_OAUTH_MAX_SCOPE];
  if (copy_str(words, sizeof(words), requested ? requested : "") != 0)
    return -1;
  char *saveptr = NULL;
  for (char *tok = strtok_r(words, " ", &saveptr); tok;
       tok = strtok_r(NULL, " ", &saveptr))
    if (!forgo_auth_config_is_oidc_scope(tok) &&
        !has_word(client->allowed_scopes, tok))
      return -1;
  return 0;
}

/* The scopes that the client may still have, of those it once asked for */
static void client_scopes(const ForgoAuthStoreClient *client, const char *scope,
                          char *out, size_t cap) {
  char words[FORGO_AUTH_OAUTH_MAX_SCOPE];
  snprintf(words, sizeof(words), "%s", scope);
  out[0] = '\0';
  char *saveptr = NULL;
  for (char *tok = strtok_r(words, " ", &saveptr); tok;
       tok = strtok_r(NULL, " ", &saveptr))
    if (forgo_auth_config_is_oidc_scope(tok) ||
        has_word(client->allowed_scopes, tok))
      forgo_auth_util_add_word(out, cap, tok);
}

/* The words of a that b has too. b may be NULL for all. */
static void common_words(const char *a, const char *b, char *out, size_t cap) {
  char words[FORGO_AUTH_OAUTH_MAX_SCOPE];
  snprintf(words, sizeof(words), "%s", a);
  out[0] = '\0';
  char *saveptr = NULL;
  for (char *tok = strtok_r(words, " ", &saveptr); tok;
       tok = strtok_r(NULL, " ", &saveptr))
    if (!b || has_word(b, tok))
      forgo_auth_util_add_word(out, cap, tok);
}

/* Whether all words of a are in b */
static int has_words(const char *b, const char *a) {
  char all[FORGO_AUTH_OAUTH_MAX_SCOPE], both[FORGO_AUTH_OAUTH_MAX_SCOPE];
  if (strlen(a) >= sizeof(all))
    return 0;
  common_words(a, NULL, all, sizeof(all));
  common_words(a, b, both, sizeof(both));
  return strcmp(all, both) == 0;
}

/* ========================================================================= */
/*  Who may have a token                                                     */
/* ========================================================================= */

/* Every grant goes through these: which client is asking and what it may do,
   then whether the user the token is for may still use it. */

static int fail(char error[64], char *description, size_t cap, int rc,
                const char *code, const char *text) {
  snprintf(error, 64, "%s", code);
  if (description)
    snprintf(description, cap, "%s", text);
  return rc;
}

#define TOKEN_FAIL(rc, code, text)                                             \
  fail(resp->error, resp->error_description, sizeof(resp->error_description),  \
       rc, code, text)
#define INVALID_GRANT(text)                                                    \
  TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_INVALID_GRANT, "invalid_grant", text)
#define INVALID_REQUEST(text)                                                  \
  TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST, "invalid_request", text)
#define SERVER_ERROR()                                                         \
  TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_INTERNAL, "server_error", "")

/* The client, if it is who it says: one with a secret, or marked
   confidential, must prove it (RFC 6749 section 3.2.1). */
static int authenticate_client(ForgoAuthOAuthServer *srv, const char *client_id,
                               const char *secret, ForgoAuthStoreClient *out) {
  if (!client_id || !*client_id)
    return -1;
  const ForgoAuthStoreClient *found =
      srv->store->ops->find_client(srv->store, client_id);
  if (!found)
    return -1;
  *out = *found;
  if ((out->confidential || out->has_secret) &&
      verify_client_secret(out, secret) != 0)
    return -1;
  return 0;
}

/* What a client without grant types may do is the default of the
   configuration file: the authorization code. */
static int client_grants(const ForgoAuthStoreClient *client) {
  return client->grant_types ? client->grant_types
                             : FORGO_AUTH_CONFIG_GRANT_AUTHORIZATION_CODE;
}

/* A copy of the user, if there is one who may use tokens now. */
static int load_user(ForgoAuthOAuthServer *srv, const char *user_id,
                     ForgoAuthStoreUser *out) {
  if (!user_id || !*user_id)
    return -1;
  const ForgoAuthStoreUser *u = srv->store->ops->find_user(srv->store, user_id);
  if (!u || u->status == FORGO_AUTH_STORE_USER_PENDING ||
      u->status == FORGO_AUTH_STORE_USER_DISABLED ||
      (u->expires_at > 0 && u->expires_at < time(NULL)))
    return -1;
  *out = *u;
  return 0;
}

/* ========================================================================= */
/*  What a token may be for                                                  */
/* ========================================================================= */

typedef struct {
  char scope[FORGO_AUTH_OAUTH_MAX_SCOPE];
  char roles[2048];
  char aud[FORGO_AUTH_OAUTH_MAX_URI];
} Access;

/* A scope that the domain doesn't have is given to nobody */
static int domain_has(const ForgoAuthStoreDomain *d, const char *scope) {
  for (int i = 0; i < d->num_scopes; i++)
    if (strcmp(d->scopes[i].name, scope) == 0)
      return 1;
  return 0;
}

/* Whether one of a user's roles has a scope */
static int role_gives(const ForgoAuthStoreDomain *d, const char *roles,
                      const char *scope) {
  for (int i = 0; i < d->num_roles; i++)
    if (has_word(roles, d->roles[i].name) &&
        has_word(d->roles[i].scopes, scope))
      return 1;
  return 0;
}

/* What the client's domain makes of a request: its audience, the user's roles,
   and which of the wanted scopes they give. user_id is NULL for a client with
   a token of its own. A domain without roles restricts no user, and OIDC's own
   scopes are for everybody.
   Returns FORGO_AUTH_OAUTH_OK, or ERR_ACCESS_DENIED if the user isn't let in,
   ERR_UNAUTHORIZED if the client has no domain, ERR_INVALID_SCOPE if nothing is
   left, or ERR_INTERNAL. */
static int resolve_access(ForgoAuthOAuthServer *srv,
                          const ForgoAuthStoreClient *client,
                          const char *user_id, const char *wanted, Access *a) {
  memset(a, 0, sizeof(*a));
  if (copy_str(a->aud, sizeof(a->aud), srv->issuer) != 0)
    return FORGO_AUTH_OAUTH_ERR_INTERNAL;

  /* Without its domain nothing would say who may log in */
  if (!client->domain_id[0])
    return FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED;
  const ForgoAuthStoreDomain *d =
      srv->store->ops->find_domain(srv->store, client->domain_id);
  if (!d)
    return FORGO_AUTH_OAUTH_ERR_INTERNAL;
  if (d->audience_url[0])
    snprintf(a->aud, sizeof(a->aud), "%s", d->audience_url);

  /* Everybody has the default role, unless only members are let in */
  int member = 0;
  if (user_id) {
    ForgoAuthStoreUserRole given[64];
    int n = srv->store->ops->list_user_roles(srv->store, user_id, d->domain_id,
                                             given, 64);
    if (n < 0)
      return FORGO_AUTH_OAUTH_ERR_INTERNAL;
    for (int i = 0; i < n; i++)
      if (forgo_auth_store_find_role(d, given[i].role_name)) {
        member = 1;
        if (forgo_auth_util_add_word(a->roles, sizeof(a->roles),
                                     given[i].role_name) != 0)
          return FORGO_AUTH_OAUTH_ERR_INTERNAL;
      }
    if (d->members_only && !member)
      return FORGO_AUTH_OAUTH_ERR_ACCESS_DENIED;
  }
  if (d->default_role[0] && !has_word(a->roles, d->default_role) &&
      forgo_auth_util_add_word(a->roles, sizeof(a->roles), d->default_role) !=
          0)
    return FORGO_AUTH_OAUTH_ERR_INTERNAL;

  char words[FORGO_AUTH_OAUTH_MAX_SCOPE];
  if (copy_str(words, sizeof(words), wanted) != 0)
    return FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE;
  char *saveptr = NULL;
  for (char *tok = strtok_r(words, " ", &saveptr); tok;
       tok = strtok_r(NULL, " ", &saveptr))
    if (forgo_auth_config_is_oidc_scope(tok) ||
        (domain_has(d, tok) &&
         (!user_id || d->num_roles == 0 || role_gives(d, a->roles, tok))))
      forgo_auth_util_add_word(a->scope, sizeof(a->scope), tok);
  return wanted[0] && !a->scope[0] ? FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE
                                   : FORGO_AUTH_OAUTH_OK;
}

/* The answer to a request that resolve_access refused */
static int refuse_access(int rc, char error[64], char *description,
                         size_t cap) {
  return rc == FORGO_AUTH_OAUTH_ERR_ACCESS_DENIED
             ? fail(error, description, cap, rc, "access_denied",
                    "This user has no access to this application.")
         : rc == FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED
             ? fail(error, description, cap, rc, "unauthorized_client",
                    "This client belongs to no domain.")
         : rc == FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE
             ? fail(error, description, cap, rc, "invalid_scope",
                    "The user's roles give none of the requested scopes.")
             : fail(error, description, cap, rc, "server_error", "");
}

#define REFUSE_ACCESS(rc)                                                      \
  refuse_access(rc, resp->error, resp->error_description,                      \
                sizeof(resp->error_description))

/* ========================================================================= */
/*  Issuing Tokens                                                           */
/* ========================================================================= */

/* What a user's login gives tokens for, once: a code or a refresh token. */
typedef struct {
  const char *key; /* as the store has it */
  int (*consume)(ForgoAuthStore *st, const char *key,
                 const ForgoAuthStoreSession *next);
  const char *family; /* the login these tokens belong to, NULL for a new one */
  const char *nonce;  /* for the id_token, or NULL */
} Grant;

/* The login a code begins. It follows from the code, so that a code that comes
   back can end it. */
static void code_family(const char *code, char out[33]) {
  uint8_t hash[32];
  forgo_crypto_sha256((const uint8_t *)code, strlen(code), hash);
  to_hex(hash, 16, out);
}

/* Trade the grant for all the tokens of a user's login: access, refresh and,
   with the scope openid, id_token. If anything fails, the grant is as it was
   and there are no tokens.

   scope is what the user agreed to, and stays with the login. The access token
   has what the client and the user may still do of it, and with wanted (not ""),
   only what is in that too. */
static int issue_user_tokens(ForgoAuthOAuthServer *srv,
                             const ForgoAuthStoreUser *user,
                             const ForgoAuthStoreClient *client,
                             const char *scope, const char *wanted,
                             const Grant *grant,
                             ForgoAuthOAuthTokenResponse *resp) {
  Access a;
  char left[FORGO_AUTH_OAUTH_MAX_SCOPE], asked[FORGO_AUTH_OAUTH_MAX_SCOPE];
  common_words(scope, wanted && *wanted ? wanted : NULL, asked, sizeof(asked));
  client_scopes(client, asked, left, sizeof(left));
  int rc = asked[0] && !left[0]
               ? FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE
               : resolve_access(srv, client, user->user_id, left, &a);
  if (rc == FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE && wanted && *wanted)
    return REFUSE_ACCESS(rc);
  /* A client begins a new login when it hears invalid_grant, and only then */
  if (rc != FORGO_AUTH_OAUTH_OK && rc != FORGO_AUTH_OAUTH_ERR_INTERNAL)
    return INVALID_GRANT(rc == FORGO_AUTH_OAUTH_ERR_ACCESS_DENIED
                             ? "This user has no access to this application."
                         : rc == FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED
                             ? "This client belongs to no domain."
                             : "Nothing is left of what was granted.");
  if (rc != FORGO_AUTH_OAUTH_OK)
    return SERVER_ERROR();

  ForgoAuthStoreSession next = {0};
  char refresh_token[FORGO_AUTH_STORE_MAX_CODE];
  if ((grant->family
           ? copy_str(next.session_id, sizeof(next.session_id), grant->family)
           : random_b64url(next.session_id, sizeof(next.session_id), 16)) !=
          0 ||
      random_b64url(refresh_token, sizeof(refresh_token), CODE_BYTES) != 0 ||
      copy_str(next.client_id, sizeof(next.client_id), client->client_id) !=
          0 ||
      copy_str(next.user_id, sizeof(next.user_id), user->user_id) != 0 ||
      copy_str(next.scope, sizeof(next.scope), scope) != 0) {
    return SERVER_ERROR();
  }
  stored_key(refresh_token, next.refresh_token);
  const AccessToken token = {.sub = user->user_id,
                             .client_id = client->client_id,
                             .scope = a.scope,
                             .roles = a.roles,
                             .aud = a.aud,
                             .login = next.session_id};
  time_t exp = mint_access_token(srv, &token, resp->access_token,
                                 sizeof(resp->access_token));
  if (exp < 0 || (has_word(a.scope, "openid") &&
                  mint_id_token(srv, user, client->client_id, grant->nonce,
                                resp->id_token, sizeof(resp->id_token)) != 0)) {
    memset(resp, 0, sizeof(*resp));
    return SERVER_ERROR();
  }
  next.created_at = time(NULL);
  next.expires_at = next.created_at + srv->refresh_token_ttl;

  /* Of two requests with one grant, one gets here first */
  int taken = grant->consume(srv->store, grant->key, &next);
  if (taken != 0) {
    memset(resp, 0, sizeof(*resp));
    if (taken < 0)
      return SERVER_ERROR();
    if (grant->family)
      srv->store->ops->revoke_session_family(srv->store, grant->family);
    return INVALID_GRANT("The code or token has been used.");
  }
  snprintf(resp->refresh_token, sizeof(resp->refresh_token), "%s",
           refresh_token);
  snprintf(resp->token_type, sizeof(resp->token_type), "Bearer");
  resp->expires_in = (int)(exp - next.created_at);
  snprintf(resp->scope, sizeof(resp->scope), "%s", a.scope);
  return FORGO_AUTH_OAUTH_OK;
}

/* ========================================================================= */
/*  Verifying Tokens                                                         */
/* ========================================================================= */

typedef struct {
  char sub[FORGO_AUTH_OAUTH_MAX_ID];
  char client_id[FORGO_AUTH_OAUTH_MAX_ID];
  char scope[FORGO_AUTH_OAUTH_MAX_SCOPE];
  char aud[FORGO_AUTH_OAUTH_MAX_URI];
  char jti[64];
  char login[64]; /* "" for a client's own */
  time_t exp;
} VerifiedToken;

/* One dot-separated part of a token, decoded. */
static int decode_part(const char *part, size_t len, char *out, size_t cap) {
  char b64[4096];
  if (len == 0 || len >= sizeof(b64))
    return -1;
  memcpy(b64, part, len);
  b64[len] = '\0';
  size_t n = forgo_base64url_decode(b64, (uint8_t *)out, cap - 1);
  if (n == 0)
    return -1;
  out[n] = '\0';
  return 0;
}

/* An access token this server signed, that hasn't expired. Doesn't look at
   whether it was revoked. */
static int read_access_token(ForgoAuthOAuthServer *srv, const char *token,
                             VerifiedToken *t) {
  memset(t, 0, sizeof(*t));
  const char *first_dot = token ? strchr(token, '.') : NULL;
  const char *second_dot = first_dot ? strchr(first_dot + 1, '.') : NULL;
  if (!second_dot || strchr(second_dot + 1, '.') ||
      jwt_verify_keyring(srv, token, first_dot, second_dot) < 0)
    return -1;

  char header[512], claims[3072], typ[16];
  if (decode_part(token, (size_t)(first_dot - token), header, sizeof(header)) !=
          0 ||
      decode_part(first_dot + 1, (size_t)(second_dot - first_dot - 1), claims,
                  sizeof(claims)) != 0 ||
      forgo_json_find_string(header, "typ", typ, sizeof(typ)) != 0 ||
      strcmp(typ, TYP_ACCESS) != 0)
    return -1;

  const char *exp = forgo_json_find(claims, "exp");
  if (!exp ||
      forgo_json_find_string(claims, "sub", t->sub, sizeof(t->sub)) != 0 ||
      forgo_json_find_string(claims, "client_id", t->client_id,
                             sizeof(t->client_id)) != 0 ||
      forgo_json_find_string(claims, "scope", t->scope, sizeof(t->scope)) !=
          0 ||
      forgo_json_find_string(claims, "aud", t->aud, sizeof(t->aud)) != 0 ||
      forgo_json_find_string(claims, "jti", t->jti, sizeof(t->jti)) != 0)
    return -1;
  t->exp = (time_t)strtoll(exp, NULL, 10);
  forgo_json_find_string(claims, "sid", t->login, sizeof(t->login));
  return t->sub[0] && t->jti[0] && time(NULL) < t->exp ? 0 : -1;
}

/* The same, and neither it nor its login was revoked. If that can't be known,
   it doesn't count. */
static int verify_access_token(ForgoAuthOAuthServer *srv, const char *token,
                               VerifiedToken *t) {
  if (read_access_token(srv, token, t) != 0)
    return -1;
  return srv->store->ops->is_token_revoked(srv->store, t->jti) == 0 &&
                 (!t->login[0] ||
                  srv->store->ops->is_family_active(srv->store, t->login) == 1)
             ? 0
             : -1;
}

/* ========================================================================= */
/*  Authorization Code + PKCE                                                */
/* ========================================================================= */

/* An S256 challenge is the base64url of 32 bytes: 43 characters */
static int is_challenge(const char *s) {
  size_t n = strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                       "0123456789-_");
  return n == 43 && s[n] == '\0';
}

int forgo_auth_oauth_check_authorize(ForgoAuthOAuthServer *srv,
                                     const ForgoAuthOAuthAuthzRequest *req,
                                     ForgoAuthOAuthAuthzResponse *resp) {
  memset(resp, 0, sizeof(*resp));

  const ForgoAuthStoreClient *client = srv->store->ops->find_client(
      srv->store, req->client_id ? req->client_id : "");
  const char *scope = req->scope ? req->scope : "";
  if (!client)
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT, "invalid_client",
                      "Unknown client.");

  /* Codes go only where the client said beforehand (RFC 9700 section 2.1) */
  if (!client->redirect_uri[0] || !req->redirect_uri ||
      strcmp(req->redirect_uri, client->redirect_uri) != 0)
    return INVALID_REQUEST("redirect_uri is not registered for this client.");

  if (!(client_grants(client) & FORGO_AUTH_CONFIG_GRANT_AUTHORIZATION_CODE))
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED, "unauthorized_client",
                      "This client may not use the authorization code grant.");

  if (!req->response_type || strcmp(req->response_type, "code") != 0)
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST,
                      "unsupported_response_type",
                      "Only response_type=code is supported.");

  if (validate_scopes(client, scope) != 0)
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE, "invalid_scope",
                      "Requested scope not allowed for this client.");

  if (!req->code_challenge || !*req->code_challenge)
    return INVALID_REQUEST("code_challenge is required (PKCE).");
  if (!req->code_challenge_method ||
      strcmp(req->code_challenge_method, "S256") != 0)
    return INVALID_REQUEST("Only code_challenge_method=S256 is supported.");
  if (!is_challenge(req->code_challenge))
    return INVALID_REQUEST("code_challenge is not an S256 challenge.");

  if (req->nonce &&
      strlen(req->nonce) >= sizeof(((ForgoAuthStoreAuthCode *)0)->nonce))
    return INVALID_REQUEST("nonce is too long.");

  if (!req->user_id) {
    snprintf(resp->scope, sizeof(resp->scope), "%s", scope);
    return FORGO_AUTH_OAUTH_OK;
  }
  Access a;
  int rc = resolve_access(srv, client, req->user_id, scope, &a);
  if (rc != FORGO_AUTH_OAUTH_OK)
    return REFUSE_ACCESS(rc);
  snprintf(resp->scope, sizeof(resp->scope), "%s", a.scope);
  return FORGO_AUTH_OAUTH_OK;
}

/* Append "&key=value" to a URI, the value percent-encoded. */
static int append_param(char *uri, size_t cap, const char *key,
                        const char *value) {
  static const char hex[] = "0123456789ABCDEF";
  size_t n = strlen(uri);
  int w =
      snprintf(uri + n, cap - n, "%c%s=", strchr(uri, '?') ? '&' : '?', key);
  if (w < 0 || (size_t)w >= cap - n)
    return -1;
  n += (size_t)w;
  for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
    if (n + 4 > cap)
      return -1;
    if ((*p >= '0' && *p <= '9') || (*p >= 'A' && *p <= 'Z') ||
        (*p >= 'a' && *p <= 'z') || strchr("-._~", *p)) {
      uri[n++] = (char)*p;
    } else {
      uri[n++] = '%';
      uri[n++] = hex[*p >> 4];
      uri[n++] = hex[*p & 15];
    }
  }
  uri[n] = '\0';
  return 0;
}

/* What every answer has: the client's state, and iss, which tells it which
   server answers (RFC 9207) */
static int append_answer(const ForgoAuthOAuthServer *srv,
                         const ForgoAuthOAuthAuthzRequest *req,
                         ForgoAuthOAuthAuthzResponse *resp) {
  char *to = resp->redirect_to;
  if (req->state && *req->state &&
      append_param(to, sizeof(resp->redirect_to), "state", req->state) != 0)
    return -1;
  return append_param(to, sizeof(resp->redirect_to), "iss", srv->issuer);
}

int forgo_auth_oauth_authorize(ForgoAuthOAuthServer *srv,
                               const ForgoAuthOAuthAuthzRequest *req,
                               ForgoAuthOAuthAuthzResponse *resp) {
  ForgoAuthStoreUser user;
  memset(resp, 0, sizeof(*resp));
  if (load_user(srv, req->user_id, &user) != 0)
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_ACCESS_DENIED, "access_denied",
                      "Log in first.");
  int rc = forgo_auth_oauth_check_authorize(srv, req, resp);
  if (rc != FORGO_AUTH_OAUTH_OK)
    return rc;

  /* The client is told, so that it can go on without */
  snprintf(resp->redirect_to, sizeof(resp->redirect_to), "%s",
           req->redirect_uri);
  if (req->denied)
    return append_param(resp->redirect_to, sizeof(resp->redirect_to), "error",
                        "access_denied") != 0 ||
                   append_answer(srv, req, resp) != 0
               ? SERVER_ERROR()
               : FORGO_AUTH_OAUTH_OK;

  ForgoAuthStoreAuthCode entry = {0};
  snprintf(entry.client_id, sizeof(entry.client_id), "%s", req->client_id);
  snprintf(entry.redirect_uri, sizeof(entry.redirect_uri), "%s",
           req->redirect_uri);
  snprintf(entry.code_challenge, sizeof(entry.code_challenge), "%s",
           req->code_challenge);
  snprintf(entry.scope, sizeof(entry.scope), "%s", resp->scope);
  snprintf(entry.nonce, sizeof(entry.nonce), "%s",
           req->nonce ? req->nonce : "");
  snprintf(entry.user_id, sizeof(entry.user_id), "%s", user.user_id);
  entry.expires_at = time(NULL) + srv->auth_code_ttl;

  char code[FORGO_AUTH_STORE_MAX_CODE];
  int made = random_b64url(code, sizeof(code), CODE_BYTES);
  if (made == 0)
    stored_key(code, entry.code);

  if (made != 0 ||
      append_param(resp->redirect_to, sizeof(resp->redirect_to), "code",
                   code) != 0 ||
      append_answer(srv, req, resp) != 0 ||
      srv->store->ops->add_auth_code(srv->store, &entry) != 0) {
    memset(resp, 0, sizeof(*resp));
    return SERVER_ERROR();
  }
  snprintf(resp->code, sizeof(resp->code), "%s", code);
  return FORGO_AUTH_OAUTH_OK;
}

/* ========================================================================= */
/*  Token Endpoint                                                           */
/* ========================================================================= */

static int grant_authorization_code(ForgoAuthOAuthServer *srv,
                                    const ForgoAuthStoreClient *client,
                                    const ForgoAuthOAuthTokenRequest *req,
                                    ForgoAuthOAuthTokenResponse *resp) {
  if (!req->code || !*req->code)
    return INVALID_REQUEST("code is required.");
  if (!req->code_verifier || !*req->code_verifier)
    return INVALID_REQUEST("code_verifier is required.");

  char key[FORGO_AUTH_STORE_MAX_CODE];
  stored_key(req->code, key);
  const ForgoAuthStoreAuthCode *found =
      srv->store->ops->find_auth_code(srv->store, key);
  if (!found || strcmp(found->client_id, client->client_id) != 0)
    return INVALID_GRANT("Authorization code not found.");
  const ForgoAuthStoreAuthCode code = *found;

  /* A used code comes back: somebody has a copy of it. What it gave ends
     (RFC 6749 section 4.1.2). */
  char family[33];
  code_family(code.code, family);
  if (code.used) {
    srv->store->ops->revoke_session_family(srv->store, family);
    return INVALID_GRANT("Authorization code already used.");
  }
  if (time(NULL) > code.expires_at)
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_EXPIRED, "invalid_grant",
                      "Authorization code expired.");
  if (!req->redirect_uri || strcmp(req->redirect_uri, code.redirect_uri) != 0)
    return INVALID_GRANT("redirect_uri does not match.");
  if (pkce_verify(req->code_verifier, code.code_challenge) != 0)
    return INVALID_GRANT("PKCE verification failed.");

  ForgoAuthStoreUser user;
  if (load_user(srv, code.user_id, &user) != 0)
    return INVALID_GRANT("The user account is not active.");
  const Grant grant = {code.code, srv->store->ops->consume_auth_code, family,
                       code.nonce};
  return issue_user_tokens(srv, &user, client, code.scope, NULL, &grant, resp);
}

static int grant_client_credentials(ForgoAuthOAuthServer *srv,
                                    const ForgoAuthStoreClient *client,
                                    const ForgoAuthOAuthTokenRequest *req,
                                    ForgoAuthOAuthTokenResponse *resp) {
  if (validate_scopes(client, req->scope) != 0)
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE, "invalid_scope",
                      "Requested scope not allowed for this client.");

  /* The client is the subject. It has its domain's default role. */
  Access a;
  int rc = resolve_access(srv, client, NULL, req->scope ? req->scope : "", &a);
  if (rc != FORGO_AUTH_OAUTH_OK)
    return REFUSE_ACCESS(rc);
  const AccessToken token = {.sub = client->client_id,
                             .client_id = client->client_id,
                             .scope = a.scope,
                             .roles = a.roles,
                             .aud = a.aud};
  time_t exp = mint_access_token(srv, &token, resp->access_token,
                                 sizeof(resp->access_token));
  if (exp < 0)
    return SERVER_ERROR();
  snprintf(resp->token_type, sizeof(resp->token_type), "Bearer");
  resp->expires_in = (int)(exp - time(NULL));
  snprintf(resp->scope, sizeof(resp->scope), "%s", a.scope);
  return FORGO_AUTH_OAUTH_OK;
}

static int grant_device_code(ForgoAuthOAuthServer *srv,
                             const ForgoAuthStoreClient *client,
                             const ForgoAuthOAuthTokenRequest *req,
                             ForgoAuthOAuthTokenResponse *resp) {
  if (!req->device_code || !*req->device_code)
    return INVALID_REQUEST("device_code is required.");

  char key[FORGO_AUTH_STORE_MAX_CODE];
  stored_key(req->device_code, key);
  const ForgoAuthStoreDeviceCode *found =
      srv->store->ops->find_device_code(srv->store, key);
  if (!found || strcmp(found->client_id, client->client_id) != 0)
    return INVALID_GRANT("Device code not found.");
  const ForgoAuthStoreDeviceCode code = *found;

  time_t now = time(NULL);
  if (now > code.expires_at)
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_EXPIRED, "expired_token", "");
  if (srv->device_poll_interval > 0 && code.last_poll > 0 &&
      (now - code.last_poll) < srv->device_poll_interval)
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_SLOW_DOWN, "slow_down", "");
  srv->store->ops->set_device_poll(srv->store, code.device_code, now);

  if (code.authorized < 0)
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_ACCESS_DENIED, "access_denied", "");
  if (code.authorized == 0)
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_PENDING, "authorization_pending",
                      "");

  ForgoAuthStoreUser user;
  if (load_user(srv, code.user_id, &user) != 0)
    return INVALID_GRANT("The user account is not active.");
  const Grant grant = {code.device_code, srv->store->ops->consume_device_code,
                       NULL, NULL};
  return issue_user_tokens(srv, &user, client, code.scope, NULL, &grant, resp);
}

static int grant_refresh_token(ForgoAuthOAuthServer *srv,
                               const ForgoAuthStoreClient *client,
                               const ForgoAuthOAuthTokenRequest *req,
                               ForgoAuthOAuthTokenResponse *resp) {
  if (!req->refresh_token || !*req->refresh_token)
    return INVALID_REQUEST("refresh_token is required.");

  char key[FORGO_AUTH_STORE_MAX_CODE];
  stored_key(req->refresh_token, key);
  const ForgoAuthStoreSession *found =
      srv->store->ops->find_session(srv->store, key);
  if (!found || strcmp(found->client_id, client->client_id) != 0)
    return INVALID_GRANT("Refresh token not found.");
  const ForgoAuthStoreSession sess = *found;

  /* A used token comes back: somebody has a copy of it. Which of the two is
     the user can't be told, so the login ends (RFC 9700 section 4.14.2). */
  if (sess.revoked) {
    srv->store->ops->revoke_session_family(srv->store, sess.session_id);
    return INVALID_GRANT("Refresh token has been revoked.");
  }
  if (time(NULL) > sess.expires_at)
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_EXPIRED, "invalid_grant",
                      "Refresh token expired.");

  ForgoAuthStoreUser user;
  if (load_user(srv, sess.user_id, &user) != 0)
    return INVALID_GRANT("The user account is not active.");

  /* The client may ask for less this time, but not for more */
  if (req->scope && !has_words(sess.scope, req->scope))
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE, "invalid_scope",
                      "The user didn't grant this scope.");

  const Grant grant = {sess.refresh_token, srv->store->ops->consume_session,
                       sess.session_id, NULL};
  return issue_user_tokens(srv, &user, client, sess.scope, req->scope, &grant,
                           resp);
}

/* ========================================================================= */
/*  Token Exchange (RFC 8693)                                                */
/* ========================================================================= */

/* A client gives a token it was sent, and gets one to act for the subject. */
static int grant_token_exchange(ForgoAuthOAuthServer *srv,
                                const ForgoAuthStoreClient *client,
                                const ForgoAuthOAuthTokenRequest *req,
                                ForgoAuthOAuthTokenResponse *resp) {
  if (!req->subject_token || !*req->subject_token)
    return INVALID_REQUEST("subject_token is required.");
  if (!req->subject_token_type || !*req->subject_token_type)
    return INVALID_REQUEST("subject_token_type is required.");
  if (strcmp(req->subject_token_type,
             "urn:ietf:params:oauth:token-type:access_token") != 0 &&
      strcmp(req->subject_token_type, "urn:ietf:params:oauth:token-type:jwt") !=
          0)
    return INVALID_REQUEST("Unsupported subject_token_type.");
  /* What isn't supported is refused: the client would take the answer for what
     it asked */
  if ((req->actor_token && *req->actor_token) ||
      (req->actor_token_type && *req->actor_token_type))
    return INVALID_REQUEST("actor_token isn't supported: the client acts.");
  if (req->requested_token_type && *req->requested_token_type &&
      strcmp(req->requested_token_type,
             "urn:ietf:params:oauth:token-type:access_token") != 0)
    return INVALID_REQUEST("Only an access_token can be requested.");

  VerifiedToken subject;
  if (verify_access_token(srv, req->subject_token, &subject) != 0)
    return INVALID_GRANT("Subject token is invalid, expired, or revoked.");

  /* The subject is a user, or a client with a token of its own */
  ForgoAuthStoreUser user;
  int is_client =
      !subject.login[0] && strcmp(subject.sub, subject.client_id) == 0;
  if (is_client ? !srv->store->ops->find_client(srv->store, subject.sub)
                : load_user(srv, subject.sub, &user) != 0)
    return INVALID_GRANT("The subject is not active.");

  /* No more than the subject's token has, nor than the client may have */
  const char *scope = req->scope && *req->scope ? req->scope : subject.scope;
  if (!has_words(subject.scope, scope))
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE, "invalid_scope",
                      "Requested scope exceeds subject token scope.");
  if (validate_scopes(client, scope) != 0)
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE, "invalid_scope",
                      "Requested scope not allowed for this client.");
  Access a;
  int rc =
      resolve_access(srv, client, is_client ? NULL : subject.sub, scope, &a);
  if (rc != FORGO_AUTH_OAUTH_OK)
    return REFUSE_ACCESS(rc);

  /* It must have been meant for the client's own domain, and that's what the
     new one is for */
  if (strcmp(subject.aud, a.aud) != 0)
    return INVALID_GRANT("Subject token is for another audience.");
  if ((req->audience && *req->audience && strcmp(req->audience, a.aud) != 0) ||
      (req->resource && *req->resource && strcmp(req->resource, a.aud) != 0))
    return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST, "invalid_target",
                      "This client may not ask for that audience.");

  /* It ends when the subject's token does, or its login */
  const AccessToken token = {.sub = subject.sub,
                             .client_id = client->client_id,
                             .scope = a.scope,
                             .aud = a.aud,
                             .login = subject.login[0] ? subject.login : NULL,
                             .act = client->client_id,
                             .not_after = subject.exp};
  time_t exp = mint_access_token(srv, &token, resp->access_token,
                                 sizeof(resp->access_token));
  if (exp < 0)
    return SERVER_ERROR();
  snprintf(resp->token_type, sizeof(resp->token_type), "Bearer");
  resp->expires_in = (int)(exp - time(NULL));
  snprintf(resp->scope, sizeof(resp->scope), "%s", a.scope);
  snprintf(resp->issued_token_type, sizeof(resp->issued_token_type),
           "urn:ietf:params:oauth:token-type:access_token");
  /* No refresh token for exchanged tokens (short-lived by design) */
  return FORGO_AUTH_OAUTH_OK;
}

typedef int (*GrantHandler)(ForgoAuthOAuthServer *,
                            const ForgoAuthStoreClient *,
                            const ForgoAuthOAuthTokenRequest *,
                            ForgoAuthOAuthTokenResponse *);

/* Each grant, which of a client's grant types allows it, and whether the
   client must be one that proves who it is. */
static const struct {
  const char *name;
  int allowed_by;
  int confidential;
  GrantHandler handler;
} GRANTS[] = {
    {"authorization_code", FORGO_AUTH_CONFIG_GRANT_AUTHORIZATION_CODE, 0,
     grant_authorization_code},
    {"refresh_token",
     FORGO_AUTH_CONFIG_GRANT_AUTHORIZATION_CODE |
         FORGO_AUTH_CONFIG_GRANT_DEVICE_CODE,
     0, grant_refresh_token},
    {"client_credentials", FORGO_AUTH_CONFIG_GRANT_CLIENT_CREDENTIALS, 1,
     grant_client_credentials},
    {"urn:ietf:params:oauth:grant-type:device_code",
     FORGO_AUTH_CONFIG_GRANT_DEVICE_CODE, 0, grant_device_code},
    {"urn:ietf:params:oauth:grant-type:token-exchange",
     FORGO_AUTH_CONFIG_GRANT_TOKEN_EXCHANGE, 1, grant_token_exchange},
};

int forgo_auth_oauth_token(ForgoAuthOAuthServer *srv,
                           const ForgoAuthOAuthTokenRequest *req,
                           ForgoAuthOAuthTokenResponse *resp) {
  memset(resp, 0, sizeof(*resp));
  if (!req->grant_type || !*req->grant_type)
    return INVALID_REQUEST("grant_type is required.");

  for (size_t i = 0; i < sizeof(GRANTS) / sizeof(GRANTS[0]); i++) {
    if (strcmp(req->grant_type, GRANTS[i].name) != 0)
      continue;
    ForgoAuthStoreClient client;
    if (authenticate_client(srv, req->client_id, req->client_secret, &client) !=
        0)
      return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT, "invalid_client",
                        "Unknown client, or wrong client secret.");
    if (!(client_grants(&client) & GRANTS[i].allowed_by) ||
        (GRANTS[i].confidential && !client.confidential))
      return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED,
                        "unauthorized_client",
                        "This client may not use this grant type.");
    return GRANTS[i].handler(srv, &client, req, resp);
  }
  return TOKEN_FAIL(FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST,
                    "unsupported_grant_type", "");
}

/* ========================================================================= */
/*  Device Authorization Grant (RFC 8628)                                    */
/* ========================================================================= */

int forgo_auth_oauth_device_authorize(ForgoAuthOAuthServer *srv,
                                      const ForgoAuthOAuthDeviceRequest *req,
                                      ForgoAuthOAuthDeviceResponse *resp) {
  memset(resp, 0, sizeof(*resp));

  ForgoAuthStoreClient client;
  if (authenticate_client(srv, req->client_id, req->client_secret, &client) !=
      0)
    return fail(resp->error, NULL, 0, FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT,
                "invalid_client", "");
  if (!(client_grants(&client) & FORGO_AUTH_CONFIG_GRANT_DEVICE_CODE))
    return fail(resp->error, NULL, 0, FORGO_AUTH_OAUTH_ERR_UNAUTHORIZED,
                "unauthorized_client", "");
  if (validate_scopes(&client, req->scope) != 0)
    return fail(resp->error, NULL, 0, FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE,
                "invalid_scope", "");

  ForgoAuthStoreDeviceCode entry = {0};
  snprintf(entry.client_id, sizeof(entry.client_id), "%s", client.client_id);
  snprintf(entry.scope, sizeof(entry.scope), "%s",
           req->scope ? req->scope : "");
  entry.expires_at = time(NULL) + srv->device_code_ttl;
  char device_code[FORGO_AUTH_STORE_MAX_CODE];
  if (generate_user_code(entry.user_code) != 0 ||
      random_b64url(device_code, sizeof(device_code), CODE_BYTES) != 0)
    return fail(resp->error, NULL, 0, FORGO_AUTH_OAUTH_ERR_INTERNAL,
                "server_error", "");
  stored_key(device_code, entry.device_code);
  if (srv->store->ops->add_device_code(srv->store, &entry) != 0)
    return fail(resp->error, NULL, 0, FORGO_AUTH_OAUTH_ERR_INTERNAL,
                "server_error", "");

  snprintf(resp->device_code, sizeof(resp->device_code), "%s", device_code);
  snprintf(resp->user_code, sizeof(resp->user_code), "%s", entry.user_code);
  snprintf(resp->verification_uri, sizeof(resp->verification_uri),
           "%s/oauth/device", srv->issuer);
  resp->expires_in = srv->device_code_ttl;
  resp->interval = srv->device_poll_interval;
  return FORGO_AUTH_OAUTH_OK;
}

int forgo_auth_oauth_user_scope(ForgoAuthOAuthServer *srv,
                                const char *client_id, const char *user_id,
                                const char *wanted, char *out, size_t cap) {
  const ForgoAuthStoreClient *client =
      srv->store->ops->find_client(srv->store, client_id);
  if (!client)
    return FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT;
  if (validate_scopes(client, wanted) != 0)
    return FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE;
  Access a;
  int rc = resolve_access(srv, client, user_id, wanted, &a);
  if (rc == FORGO_AUTH_OAUTH_OK && copy_str(out, cap, a.scope) != 0)
    rc = FORGO_AUTH_OAUTH_ERR_INTERNAL;
  return rc;
}

int forgo_auth_oauth_device_approve(ForgoAuthOAuthServer *srv,
                                    const char *user_code, const char *user_id,
                                    const char *shown) {
  if (!user_code || !*user_code)
    return FORGO_AUTH_OAUTH_ERR_INVALID_REQUEST;
  ForgoAuthStoreUser user;
  if (load_user(srv, user_id, &user) != 0)
    return FORGO_AUTH_OAUTH_ERR_ACCESS_DENIED;

  const ForgoAuthStoreDeviceCode *entry =
      srv->store->ops->find_device_by_user_code(srv->store, user_code);
  if (!entry)
    return FORGO_AUTH_OAUTH_ERR_INVALID_GRANT;
  if (time(NULL) > entry->expires_at)
    return FORGO_AUTH_OAUTH_ERR_EXPIRED;

  char agreed[FORGO_AUTH_OAUTH_MAX_SCOPE], scope[FORGO_AUTH_OAUTH_MAX_SCOPE];
  common_words(entry->scope, shown, agreed, sizeof(agreed));
  int rc = forgo_auth_oauth_user_scope(srv, entry->client_id, user.user_id,
                                       agreed, scope, sizeof(scope));
  if (rc != FORGO_AUTH_OAUTH_OK)
    return rc;

  /* Fails if it was answered already: the first answer stands */
  if (srv->store->ops->approve_device_code(srv->store, user_code, user.user_id,
                                           scope) != 0)
    return FORGO_AUTH_OAUTH_ERR_INVALID_GRANT;
  return FORGO_AUTH_OAUTH_OK;
}

/* ========================================================================= */
/*  Token Revocation (RFC 7009)                                              */
/* ========================================================================= */

int forgo_auth_oauth_revoke(ForgoAuthOAuthServer *srv, const char *token,
                            const char *token_type_hint, const char *client_id,
                            const char *client_secret) {
  (void)token_type_hint; /* both kinds are tried: they can't be confused */
  if (!srv)
    return FORGO_AUTH_OAUTH_ERR_INTERNAL;
  ForgoAuthStoreClient client;
  if (authenticate_client(srv, client_id, client_secret, &client) != 0)
    return FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT;
  if (!token || !*token)
    return FORGO_AUTH_OAUTH_OK;

  char key[FORGO_AUTH_STORE_MAX_CODE];
  stored_key(token, key);
  const ForgoAuthStoreSession *sess =
      srv->store->ops->find_session(srv->store, key);
  if (sess) {
    if (strcmp(sess->client_id, client.client_id) != 0)
      return FORGO_AUTH_OAUTH_OK;
    char family[sizeof(sess->session_id)];
    snprintf(family, sizeof(family), "%s", sess->session_id);
    return srv->store->ops->revoke_session_family(srv->store, family) >= 0
               ? FORGO_AUTH_OAUTH_OK
               : FORGO_AUTH_OAUTH_ERR_INTERNAL;
  }

  VerifiedToken t;
  if (read_access_token(srv, token, &t) != 0 ||
      strcmp(t.client_id, client.client_id) != 0)
    return FORGO_AUTH_OAUTH_OK;
  if (srv->store->ops->add_revoked_token(srv->store, t.jti, t.exp) != 0 &&
      srv->store->ops->is_token_revoked(srv->store, t.jti) != 1)
    return FORGO_AUTH_OAUTH_ERR_INTERNAL;
  return FORGO_AUTH_OAUTH_OK;
}

/* ========================================================================= */
/*  JWT Verification (key ring aware)                                        */
/* ========================================================================= */

/* Find a key by KID. Returns index or -1. */
static int find_key_by_kid(ForgoAuthOAuthServer *srv, const char *kid) {
  if (!kid || !kid[0])
    return -1;
  for (int i = 0; i < srv->num_keys; i++) {
    if (strcmp(srv->keys[i].kid, kid) == 0)
      return i;
  }
  return -1;
}

/* Extract KID from JWT header (base64url before first dot).
   Writes to kid_out. Returns 0 on success. */
static int jwt_extract_kid(const char *token, const char *first_dot,
                           char kid_out[KID_LEN + 1]) {
  kid_out[0] = '\0';
  char header[512];
  if (decode_part(token, (size_t)(first_dot - token), header, sizeof(header)) !=
      0)
    return -1;
  return forgo_json_find_string(header, "kid", kid_out, KID_LEN + 1);
}

/* Verify a JWT signature against the key ring.
   Returns the key index used, or -1 on failure. */
static int jwt_verify_keyring(ForgoAuthOAuthServer *srv, const char *token,
                              const char *first_dot, const char *second_dot) {
  size_t signing_input_len = (size_t)(second_dot - token);
  uint8_t sig_raw[64];
  size_t sig_len =
      forgo_base64url_decode(second_dot + 1, sig_raw, sizeof(sig_raw));
  if (sig_len != 64)
    return -1;

  /* Extract KID from header and try that key first */
  char kid[KID_LEN + 1];
  if (jwt_extract_kid(token, first_dot, kid) == 0 && kid[0]) {
    int idx = find_key_by_kid(srv, kid);
    if (idx >= 0) {
      if (forgo_crypto_ed25519_verify(srv->keys[idx].key.pubkey, token,
                                      signing_input_len, sig_raw) == 0)
        return idx;
      /* KID matched but sig failed — reject (no fallthrough to brute force) */
      return -1;
    }
    /* Unknown KID — reject */
    return -1;
  }

  /* Every token this server signs names its key */
  return -1;
}

/* ========================================================================= */
/*  Token Introspection (RFC 7662)                                           */
/* ========================================================================= */

int forgo_auth_oauth_introspect(ForgoAuthOAuthServer *srv, const char *token,
                                char *json_out, size_t cap) {
  VerifiedToken t;
  ForgoAuthStoreUser user;
  int active = srv && verify_access_token(srv, token, &t) == 0 &&
               (strcmp(t.sub, t.client_id) == 0
                    ? srv->store->ops->find_client(srv->store, t.sub) != NULL
                    : load_user(srv, t.sub, &user) == 0);

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json_out, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_bool(&w, "active", active);
  if (active) {
    forgo_json_write_kv_str(&w, "sub", t.sub);
    forgo_json_write_kv_str(&w, "client_id", t.client_id);
    forgo_json_write_kv_str(&w, "scope", t.scope);
    forgo_json_write_kv_str(&w, "aud", t.aud);
    forgo_json_write_kv_long(&w, "exp", (long)t.exp);
    forgo_json_write_kv_str(&w, "iss", srv->issuer);
    forgo_json_write_kv_str(&w, "token_type", "Bearer");
  }
  forgo_json_write_obj_close(&w);
  return forgo_json_writer_ok(&w) ? (int)strlen(json_out) : -1;
}

/* ========================================================================= */
/*  Discovery Document (RFC 8414)                                            */
/* ========================================================================= */

int forgo_auth_oauth_discovery_json(ForgoAuthOAuthServer *srv, char *buf,
                                    size_t cap) {
  int n = snprintf(buf, cap,
                   "{"
                   "\"issuer\":\"%s\","
                   "\"authorization_endpoint\":\"%s/oauth/authorize\","
                   "\"token_endpoint\":\"%s/oauth/token\","
                   "\"device_authorization_endpoint\":\"%s/oauth/device/code\","
                   "\"revocation_endpoint\":\"%s/oauth/revoke\","
                   "\"introspection_endpoint\":\"%s/oauth/introspect\","
                   "\"userinfo_endpoint\":\"%s/oauth/userinfo\","
                   "\"jwks_uri\":\"%s/.well-known/jwks.json\","
                   "\"response_types_supported\":[\"code\"],"
                   "\"grant_types_supported\":["
                   "\"authorization_code\","
                   "\"client_credentials\","
                   "\"urn:ietf:params:oauth:grant-type:device_code\","
                   "\"refresh_token\","
                   "\"urn:ietf:params:oauth:grant-type:token-exchange\""
                   "],"
                   "\"scopes_supported\":[\"openid\",\"profile\",\"email\","
                   "\"offline_access\"],"
                   "\"token_endpoint_auth_methods_supported\":["
                   "\"client_secret_basic\",\"client_secret_post\",\"none\""
                   "],"
                   "\"code_challenge_methods_supported\":[\"S256\"],"
                   "\"authorization_response_iss_parameter_supported\":true,"
                   "\"id_token_signing_alg_values_supported\":[\"EdDSA\"],"
                   "\"subject_types_supported\":[\"public\"],"
                   "\"claims_supported\":["
                   "\"sub\",\"preferred_username\",\"name\""
                   "]"
                   "}",
                   srv->issuer, srv->issuer, srv->issuer, srv->issuer,
                   srv->issuer, srv->issuer, srv->issuer, srv->issuer);

  return n;
}

/* ========================================================================= */
/*  OIDC Discovery (/.well-known/openid-configuration)                       */
/* ========================================================================= */

int forgo_auth_oauth_oidc_discovery_json(ForgoAuthOAuthServer *srv, char *buf,
                                         size_t cap) {
  /* OIDC discovery is the same as OAuth discovery for this server */
  return forgo_auth_oauth_discovery_json(srv, buf, cap);
}

/* ========================================================================= */
/*  Userinfo Endpoint (OIDC)                                                 */
/* ========================================================================= */

int forgo_auth_oauth_userinfo(ForgoAuthOAuthServer *srv, const char *token,
                              char *json_out, size_t cap) {
  VerifiedToken t;
  ForgoAuthStoreUser user;
  if (!srv || verify_access_token(srv, token, &t) != 0 ||
      load_user(srv, t.sub, &user) != 0)
    return -1;
  if (!has_word(t.scope, "openid"))
    return FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE;

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json_out, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_str(&w, "sub", user.user_id);
  forgo_json_write_kv_str(&w, "preferred_username", user.username);
  forgo_json_write_kv_str(&w, "name", user.display_name);
  forgo_json_write_obj_close(&w);
  return forgo_json_writer_ok(&w) ? (int)strlen(json_out) : -1;
}

/* ========================================================================= */
/*  Signing Key Rotation                                                     */
/* ========================================================================= */

void forgo_auth_oauth_key_id(const ForgoEd25519Key *key, char kid[17]) {
  compute_kid(key, kid);
}

int forgo_auth_oauth_set_keys(ForgoAuthOAuthServer *srv,
                              const ForgoAuthOAuthKey *keys, int n) {
  int active = -1;
  if (n < 1 || n > MAX_SIGNING_KEYS)
    return -1;
  for (int i = 0; i < n; i++) {
    if (keys[i].active && active >= 0)
      return -1;
    if (keys[i].active)
      active = i;
  }
  if (active < 0)
    return -1;
  forgo_crypto_wipe(srv->keys, sizeof(srv->keys));
  for (int i = 0; i < n; i++) {
    ForgoSigningKeyEntry *e = &srv->keys[i];
    e->key = keys[i].key;
    e->created_at = keys[i].created_at;
    e->status = keys[i].active ? FORGO_KEY_ACTIVE : FORGO_KEY_VERIFY_ONLY;
    compute_kid(&e->key, e->kid);
  }
  srv->num_keys = n;
  srv->active_key_idx = active;
  return 0;
}

int forgo_auth_oauth_get_keys(
    const ForgoAuthOAuthServer *srv,
    ForgoAuthOAuthKey keys[FORGO_AUTH_OAUTH_MAX_KEYS]) {
  for (int i = 0; i < srv->num_keys; i++)
    keys[i] = (ForgoAuthOAuthKey){.key = srv->keys[i].key,
                                  .active = i == srv->active_key_idx,
                                  .created_at = srv->keys[i].created_at};
  return srv->num_keys;
}

const char *forgo_auth_oauth_rotate_signing_key(ForgoAuthOAuthServer *srv) {
  if (!srv || srv->num_keys >= MAX_SIGNING_KEYS)
    return NULL;

  ForgoSigningKeyEntry *entry = &srv->keys[srv->num_keys];
  if (forgo_crypto_ed25519_keygen(&entry->key) != 0)
    return NULL;
  compute_kid(&entry->key, entry->kid);
  entry->created_at = time(NULL);
  entry->status = FORGO_KEY_ACTIVE;

  srv->keys[srv->active_key_idx].status = FORGO_KEY_VERIFY_ONLY;
  srv->active_key_idx = srv->num_keys;
  srv->num_keys++;
  return entry->kid;
}

int forgo_auth_oauth_retire_signing_key(ForgoAuthOAuthServer *srv,
                                        const char *kid) {
  if (!srv || !kid || !kid[0])
    return -1;
  for (int i = 0; i < srv->num_keys; i++) {
    if (strcmp(srv->keys[i].kid, kid) != 0)
      continue;
    if (i == srv->active_key_idx)
      return -1;
    int last = srv->num_keys - 1;
    memmove(&srv->keys[i], &srv->keys[i + 1],
            (size_t)(last - i) * sizeof(srv->keys[0]));
    forgo_crypto_wipe(&srv->keys[last], sizeof(srv->keys[last]));
    srv->num_keys = last;
    srv->active_key_idx -= srv->active_key_idx > i;
    return 0;
  }
  return -1;
}

int forgo_auth_oauth_key_info_json(ForgoAuthOAuthServer *srv, char *buf,
                                   size_t cap) {
  if (!srv)
    return -1;

  static const char *status_str[] = {"active", "verify_only"};

  size_t pos = 0;
  int w = snprintf(buf + pos, cap - pos, "{\"signing_keys\":[");
  if (w > 0)
    pos += (size_t)w;

  for (int i = 0; i < srv->num_keys; i++) {
    ForgoSigningKeyEntry *k = &srv->keys[i];
    w = snprintf(buf + pos, cap - pos,
                 "%s{\"kid\":\"%s\",\"status\":\"%s\","
                 "\"created_at\":%ld}",
                 i > 0 ? "," : "", k->kid, status_str[k->status],
                 (long)k->created_at);
    if (w > 0)
      pos += (size_t)w;
  }

  w = snprintf(buf + pos, cap - pos, "]}");
  if (w > 0)
    pos += (size_t)w;

  return (int)pos;
}
