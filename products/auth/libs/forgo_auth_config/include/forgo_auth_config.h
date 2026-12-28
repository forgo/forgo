/*
    forgo_auth_config.h
    --------------
    Configuration loader for forgo-auth-server.

    Loads domains, clients, and server settings from a JSON config file.
    Each domain defines its own scopes, roles, and audience URL. Clients
    belong to a domain, and tokens are audience-bound.

    Supports environment variable overrides (FORGO_AUTH_*) and CLI argument
   overrides. Hot-reloadable via SIGHUP.

    Priority chain: CLI args > env vars > config file > compiled defaults.
*/

#ifndef FORGO_AUTH_CONFIG_H
#define FORGO_AUTH_CONFIG_H

#include <stddef.h>
#include <stdint.h>

/* ---- Dev-mode constants (single source of truth) ----

   The canonical admin token used by --dev, docker compose dev profiles,
   scripts/seed.sh, and scripts/demo.sh. Anything bootstrapping forgo for
   local development should match this value so users only ever need to
   remember ONE dev token. NOT FOR PRODUCTION.

   Shell scripts, JSON, and YAML cannot #include this header — when changing
   FORGO_AUTH_DEV_ADMIN_TOKEN, also update:
     - docker-compose.yml (FORGO_AUTH_ADMIN_TOKEN entries)
     - scripts/seed.sh    (TOKEN default)
     - scripts/demo.sh    (TOKEN constant)
     - README.md and docs/ (any visible references)

   The placeholder patterns are checked case-insensitive substring against
   admin_token at startup. If matched and the issuer is non-localhost, the
   server refuses to start. */

#define FORGO_AUTH_DEV_ADMIN_TOKEN "dev-token"

/* The encryption key in docker-compose.yml, "forgo-dev-encryption-key-32bytes".
   Anyone can know it: refused where others can come. */
#define FORGO_AUTH_DEV_ENCRYPTION_KEY                                          \
  "Zm9yZ28tZGV2LWVuY3J5cHRpb24ta2V5LTMyYnl0ZXM="

/* NULL-terminated list of placeholder substrings. Extend by inserting before
   the trailing NULL — order doesn't matter; matching is OR. */
extern const char *const FORGO_AUTH_PLACEHOLDER_TOKEN_PATTERNS[];

/* ---- Limits ---- */

#define FORGO_AUTH_CONFIG_MAX_STR 256
#define FORGO_AUTH_CONFIG_MAX_URI 1024

/* ---- Grant types ---- */

#define FORGO_AUTH_CONFIG_GRANT_AUTHORIZATION_CODE (1 << 0)
#define FORGO_AUTH_CONFIG_GRANT_CLIENT_CREDENTIALS (1 << 1)
#define FORGO_AUTH_CONFIG_GRANT_DEVICE_CODE (1 << 2)
#define FORGO_AUTH_CONFIG_GRANT_TOKEN_EXCHANGE (1 << 3)

/* ---- Data structures ---- */

typedef struct {
  /* Server settings */
  char issuer[FORGO_AUTH_CONFIG_MAX_URI];
  int dev; /* started with --dev */
  int port;
  char bind[64];   /* the address to listen on, "" for all */
  int signing_alg; /* 2=EdDSA (only supported) */
  char privkey_path[FORGO_AUTH_CONFIG_MAX_URI];

  /* TTLs (seconds) */
  int access_token_ttl;
  int auth_code_ttl;
  int device_code_ttl;
  int device_poll_interval;
  int refresh_token_ttl;

  /* Admin */
  char admin_token[FORGO_AUTH_CONFIG_MAX_STR];

  /* The text of the file, for the clients and domains in it: those are for the
     store. NULL without a file. See forgo_auth_config_drop_file. */
  char *file;

  /* Storage backend URI (empty = in-memory) */
  char store_uri[FORGO_AUTH_CONFIG_MAX_URI];

  /* Config file path (for reload) */
  char config_path[FORGO_AUTH_CONFIG_MAX_URI];

  /* User identity settings */
  int user_session_ttl;     /* login session TTL in seconds (default: 86400) */
  int invite_ttl;           /* invite link TTL in seconds (default: 604800) */
  int registration_enabled; /* allow self-service registration (default: 0) */

  /* Encryption key for PII (32 bytes, base64-encoded in env var) */
  uint8_t encryption_key[32];
  int has_encryption_key;
  /* The one until now, to encrypt everything anew with encryption_key */
  uint8_t old_encryption_key[32];
  int has_old_encryption_key;
  int bad_encryption_key; /* one was given that isn't 32 bytes in base64 */

  /* Email delivery */
  char email_webhook[FORGO_AUTH_CONFIG_MAX_URI]; /* webhook URL for email */
  char email_webhook_secret
      [FORGO_AUTH_CONFIG_MAX_STR];           /* signs what is sent to it */
  char smtp_host[FORGO_AUTH_CONFIG_MAX_STR]; /* raw SMTP host */
  int smtp_port;                             /* raw SMTP port (default 25) */
  char smtp_from[FORGO_AUTH_CONFIG_MAX_STR]; /* SMTP envelope sender */

  /* Email verification & identity */
  int require_email;          /* require email for new accounts (default 1) */
  int email_verification_ttl; /* verification token TTL in seconds (default 86400) */

  /* Keyring directory for key rotation (PEM files + keyring.json) */
  char keyring_path[FORGO_AUTH_CONFIG_MAX_URI];

  /* Security: mark cookies Secure, emit HSTS (for TLS-terminating proxies) */
  int secure_cookies;

  /* CORS: allowed origin for admin API (empty = same-origin only) */
  char cors_admin_origin[FORGO_AUTH_CONFIG_MAX_URI];

  /* Proxies whose X-Forwarded-For is believed: addresses and networks */
  char trusted_proxies[FORGO_AUTH_CONFIG_MAX_URI];
} ForgoAuthConfig;

/* ---- API ---- */

/*
 * Initialize config with compiled defaults.
 */
void forgo_auth_config_defaults(ForgoAuthConfig *cfg);

/*
 * Load config from a JSON file.
 * Returns 0 on success, -1 on error (logs to stderr).
 * Fields not present in the file retain their current values.
 *
 * The file is one whole JSON object. Its "clients" and "domains" aren't looked
 * at here, but top-level "scopes"/"roles" without "domains" is an error (legacy
 * format no longer supported).
 */
int forgo_auth_config_load_file(ForgoAuthConfig *cfg, const char *path);

/* Forget the text of the file, which has secrets */
void forgo_auth_config_drop_file(ForgoAuthConfig *cfg);

/*
 * Apply environment variable overrides. Returns 0, or -1 if one has a value
 * that makes no sense (logs to stderr).
 */
int forgo_auth_config_apply_env(ForgoAuthConfig *cfg);

/*
 * Everything that must be so, whether the server starts with this config or a
 * reload brings it. Returns 0, or -1 if it can't be used (logs to stderr).
 */
int forgo_auth_config_validate(const ForgoAuthConfig *cfg);

/* A whole number of at most nine digits, and nothing else. 0, or -1. */
int forgo_auth_config_number(const char *v, int *out);

/* ---- OIDC protocol scopes ---- */

/*
 * Check if a scope name is an OIDC protocol scope (openid, profile, email,
 * offline_access). These are always valid without being configured in a domain.
 */
int forgo_auth_config_is_oidc_scope(const char *name);

/* ---- Bootstrap safety checks ---- */

/*
 * Check if an admin token looks like a placeholder ("change-me-...",
 * "your-token-here", "REPLACE_ME", etc.). Used to prevent shipping the
 * example config straight to production. Case-insensitive substring match.
 * Returns 1 if the token looks like a placeholder, 0 otherwise.
 */
int forgo_auth_config_admin_token_is_placeholder(const char *token);

/*
 * Check if an issuer URL points at a loopback address (http://localhost,
 * http://127.0.0.1, http://[::1]). Used to scope safety guards: localhost
 * issuer signals an obvious dev environment.
 * Returns 1 if loopback, 0 otherwise.
 */
int forgo_auth_config_issuer_is_loopback(const char *issuer);

#endif /* FORGO_AUTH_CONFIG_H */
