/*
    forgo_auth_config.c
    --------------
    Config loader for forgo-auth-server.

    Top-level "scopes"/"roles" without "domains" is a fatal error.
*/

#define _POSIX_C_SOURCE 200809L

#include "forgo_auth_config.h"
#include "forgo_auth_util.h"
#include "forgo_crypto.h"
#include "forgo_json.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

/* ========================================================================= */
/*  Config Defaults                                                          */
/* ========================================================================= */

void forgo_auth_config_defaults(ForgoAuthConfig *cfg) {
  memset(cfg, 0, sizeof(*cfg));
  cfg->port = 8080;
  cfg->signing_alg = 2; /* EdDSA */
  cfg->access_token_ttl = 3600;
  cfg->auth_code_ttl = 600;
  cfg->device_code_ttl = 1800;
  cfg->device_poll_interval = 5;
  cfg->refresh_token_ttl = 2592000; /* 30 days */
  cfg->user_session_ttl = 86400;    /* 24 hours */
  cfg->invite_ttl = 604800;         /* 7 days */
  snprintf(cfg->trusted_proxies, sizeof(cfg->trusted_proxies),
           "127.0.0.1, ::1");
  cfg->registration_enabled = 0;
  cfg->smtp_port = 25;
  cfg->require_email = 1;
  cfg->email_verification_ttl = 86400; /* 24 hours */
}

/* ========================================================================= */
/*  Settings                                                                 */
/* ========================================================================= */

typedef enum { TEXT, NUMBER, FLAG, ELSEWHERE } Kind;

#define AT(field) offsetof(ForgoAuthConfig, field)
#define TEXT_AT(field) AT(field), sizeof(((ForgoAuthConfig *)0)->field)

/* Each setting: its name in the file, in the environment, and where it goes. */
static const struct {
  const char *key, *env;
  Kind kind;
  size_t at, size;
  int empty_counts; /* set to nothing in the environment means nothing */
} SETTINGS[] = {
    {"issuer", "FORGO_AUTH_ISSUER", TEXT, TEXT_AT(issuer), 0},
    {"port", "FORGO_AUTH_PORT", NUMBER, AT(port), 0, 0},
    {"bind", "FORGO_AUTH_BIND", TEXT, TEXT_AT(bind), 0},
    {"privkey_path", "FORGO_AUTH_KEY", TEXT, TEXT_AT(privkey_path), 0},
    {"keyring_path", "FORGO_AUTH_KEYRING_PATH", TEXT, TEXT_AT(keyring_path), 1},
    {"access_token_ttl", "FORGO_AUTH_ACCESS_TTL", NUMBER, AT(access_token_ttl),
     0, 0},
    {"auth_code_ttl", "FORGO_AUTH_CODE_TTL", NUMBER, AT(auth_code_ttl), 0, 0},
    {"device_code_ttl", "FORGO_AUTH_DEVICE_TTL", NUMBER, AT(device_code_ttl), 0,
     0},
    {"device_poll_interval", NULL, NUMBER, AT(device_poll_interval), 0, 0},
    {"refresh_token_ttl", "FORGO_AUTH_REFRESH_TTL", NUMBER,
     AT(refresh_token_ttl), 0, 0},
    {"user_session_ttl", "FORGO_AUTH_SESSION_TTL", NUMBER, AT(user_session_ttl),
     0, 0},
    {"invite_ttl", "FORGO_AUTH_INVITE_TTL", NUMBER, AT(invite_ttl), 0, 0},
    {"email_verification_ttl", NULL, NUMBER, AT(email_verification_ttl), 0, 0},
    {"admin_token", "FORGO_AUTH_ADMIN_TOKEN", TEXT, TEXT_AT(admin_token), 0},
    {"store", "FORGO_AUTH_STORE", TEXT, TEXT_AT(store_uri), 0},
    {"email_webhook", "FORGO_AUTH_EMAIL_WEBHOOK", TEXT, TEXT_AT(email_webhook),
     0},
    {"email_webhook_secret", "FORGO_AUTH_EMAIL_WEBHOOK_SECRET", TEXT,
     TEXT_AT(email_webhook_secret), 0},
    {"smtp_host", "FORGO_AUTH_SMTP_HOST", TEXT, TEXT_AT(smtp_host), 0},
    {"smtp_port", "FORGO_AUTH_SMTP_PORT", NUMBER, AT(smtp_port), 0, 0},
    {"smtp_from", "FORGO_AUTH_SMTP_FROM", TEXT, TEXT_AT(smtp_from), 0},
    {"require_email", "FORGO_AUTH_REQUIRE_EMAIL", FLAG, AT(require_email), 0,
     0},
    {"registration_enabled", "FORGO_AUTH_REGISTRATION", FLAG,
     AT(registration_enabled), 0, 0},
    {"secure_cookies", "FORGO_AUTH_SECURE_COOKIES", FLAG, AT(secure_cookies), 0,
     0},
    {"trusted_proxies", "FORGO_AUTH_TRUSTED_PROXIES", TEXT,
     TEXT_AT(trusted_proxies), 1},
    {"cors_admin_origin", "FORGO_AUTH_CORS_ADMIN_ORIGIN", TEXT,
     TEXT_AT(cors_admin_origin), 0},
    {"signing_alg", "FORGO_AUTH_ALG", ELSEWHERE, 0, 0, 0}, /* always EdDSA */
    {"domains", NULL, ELSEWHERE, 0, 0, 0},
    {"clients", NULL, ELSEWHERE, 0, 0, 0},
    {"scopes", NULL, ELSEWHERE, 0, 0, 0}, /* in domains now: see below */
    {"roles", NULL, ELSEWHERE, 0, 0, 0},
    {NULL, "FORGO_AUTH_WORKERS", ELSEWHERE, 0, 0, 0},
    {NULL, "FORGO_AUTH_KEY_PEM", ELSEWHERE, 0, 0, 0},
    {NULL, "FORGO_AUTH_ENCRYPTION_KEY", ELSEWHERE, 0, 0, 0},
    {NULL, "FORGO_AUTH_ENCRYPTION_KEY_OLD", ELSEWHERE, 0, 0, 0},
    {NULL, "FORGO_AUTH_ACCEPT_LOST_RECORDS", ELSEWHERE, 0, 0, 0},
};
#define NUM_SETTINGS (sizeof(SETTINGS) / sizeof(SETTINGS[0]))

static int put_text(ForgoAuthConfig *cfg, size_t i, const char *value) {
  if (strlen(value) >= SETTINGS[i].size)
    return -1;
  snprintf((char *)cfg + SETTINGS[i].at, SETTINGS[i].size, "%s", value);
  return 0;
}

/* One that nobody knows is a mistake in the name, and would be missed */
static int read_settings(ForgoAuthConfig *cfg, const char *json) {
  static const char *const WANTED[] = {"text that isn't too long",
                                       "a whole number", "true or false", ""};
  char key[64] = "";
  int more;
  while ((more = forgo_json_next_member(&json, key, sizeof(key))) == 1) {
    size_t i = 0;
    while (i < NUM_SETTINGS &&
           (!SETTINGS[i].key || strcmp(SETTINGS[i].key, key) != 0))
      i++;
    if (i == NUM_SETTINGS) {
      if (key[0] == '_') /* a comment */
        continue;
      fprintf(stderr, "forgo: ERROR: config file: unknown setting \"%s\"\n",
              key);
      return -1;
    }
    int *number = (int *)(void *)((char *)cfg + SETTINGS[i].at), ok = 1;
    char text[FORGO_AUTH_CONFIG_MAX_URI + 1];
    if (SETTINGS[i].kind == TEXT)
      ok = forgo_json_str(json, text, sizeof(text)) &&
           put_text(cfg, i, text) == 0;
    else if (SETTINGS[i].kind == NUMBER)
      ok = forgo_json_int(json, number) != NULL;
    else if (SETTINGS[i].kind == FLAG)
      ok = forgo_json_bool(json, number) != NULL;
    forgo_crypto_wipe(text, sizeof(text));
    if (!ok) {
      fprintf(stderr, "forgo: ERROR: config file: %s must be %s\n", key,
              WANTED[SETTINGS[i].kind]);
      return -1;
    }
  }
  return more;
}

/* ========================================================================= */
/*  Load Config File                                                         */
/* ========================================================================= */

int forgo_auth_config_load_file(ForgoAuthConfig *cfg, const char *path) {
  /* Check file permissions — warn if group/other readable (1e) */
  struct stat st;
  if (stat(path, &st) == 0 && (st.st_mode & 0077)) {
    fprintf(stderr,
            "forgo_auth_config: WARNING: config file '%s' is readable by "
            "group/other (mode %04o). This file may contain secrets "
            "(admin_token, master_key). Run: chmod 600 %s\n",
            path, (unsigned)(st.st_mode & 0777), path);
  }

  FILE *f = fopen(path, "r");
  if (!f) {
    fprintf(stderr, "forgo_auth_config: cannot open %s: ", path);
    perror("");
    return -1;
  }

  /* Read entire file */
  fseek(f, 0, SEEK_END);
  long size = ftell(f);
  if (size <= 0 || size > 256 * 1024) {
    fprintf(stderr, "forgo_auth_config: file too large or empty: %s\n", path);
    fclose(f);
    return -1;
  }
  fseek(f, 0, SEEK_SET);

  char *buf = malloc((size_t)size + 1);
  if (!buf) {
    fclose(f);
    return -1;
  }

  size_t nread = fread(buf, 1, (size_t)size, f);
  fclose(f);
  buf[nread] = '\0';
  /* One that somebody is writing at this moment isn't whole */
  if (strlen(buf) != (size_t)size || !forgo_json_is_object(buf)) {
    fprintf(stderr, "forgo_auth_config: %s isn't one JSON object\n", path);
    forgo_crypto_wipe(buf, (size_t)size);
    free(buf);
    return -1;
  }

  /* Store config path */
  snprintf(cfg->config_path, sizeof(cfg->config_path), "%s", path);

  if (read_settings(cfg, buf) != 0) {
    forgo_crypto_wipe(buf, (size_t)size);
    free(buf);
    return -1;
  }

  /* Detect format: require "domains" array */
  const char *domains_val = forgo_json_find(buf, "domains");
  const char *scopes_val = forgo_json_find(buf, "scopes");
  const char *roles_val = forgo_json_find(buf, "roles");

  if (!domains_val && (scopes_val || roles_val)) {
    fprintf(stderr,
            "forgo_auth_config: error: top-level \"scopes\"/\"roles\" found "
            "without \"domains\" array. Move scopes and roles into a domain. "
            "See forgo-auth.example.json.\n");
    free(buf);
    return -1;
  }

  if (domains_val && (scopes_val || roles_val)) {
    fprintf(stderr,
            "forgo_auth_config: warning: top-level \"scopes\"/\"roles\" "
            "ignored — only \"domains\" scopes/roles are used\n");
  }

  cfg->file = buf;
  return 0;
}

void forgo_auth_config_drop_file(ForgoAuthConfig *cfg) {
  if (cfg->file)
    forgo_crypto_wipe(cfg->file, strlen(cfg->file));
  free(cfg->file);
  cfg->file = NULL;
}

/* ========================================================================= */
/*  Environment Variable Overrides                                           */
/* ========================================================================= */

static int env_flag(const char *v, int *out) {
  static const char *const YES[] = {"1", "true", "yes", "on"}, *const NO[] = {
                                                                   "0", "false",
                                                                   "no", "off"};
  for (int i = 0; i < 4; i++)
    if (strcasecmp(v, YES[i]) == 0 || strcasecmp(v, NO[i]) == 0) {
      *out = strcasecmp(v, YES[i]) == 0;
      return 0;
    }
  return -1;
}

int forgo_auth_config_number(const char *v, int *out) {
  size_t digits = strspn(v, "0123456789");
  if (digits == 0 || digits > 9 || v[digits])
    return -1;
  *out = atoi(v);
  return 0;
}

int forgo_auth_config_apply_env(ForgoAuthConfig *cfg) {
  extern char **environ;
  static const char *const WANTED[] = {"isn't", "a whole number",
                                       "1 or 0, true or false, yes or no", ""};
  for (size_t i = 0; i < NUM_SETTINGS; i++) {
    const char *v = SETTINGS[i].env ? getenv(SETTINGS[i].env) : NULL;
    if (!v || (!*v && !SETTINGS[i].empty_counts))
      continue;
    /* Not the operator's: Kubernetes sets it for a Service called forgo-auth */
    if (strcmp(SETTINGS[i].env, "FORGO_AUTH_PORT") == 0 &&
        strncmp(v, "tcp://", 6) == 0)
      continue;
    int *number = (int *)(void *)((char *)cfg + SETTINGS[i].at), rc = 0;
    if (SETTINGS[i].kind == TEXT)
      rc = put_text(cfg, i, v);
    else if (SETTINGS[i].kind == NUMBER)
      rc = forgo_auth_config_number(v, number);
    else if (SETTINGS[i].kind == FLAG)
      rc = env_flag(v, number);
    if (rc != 0) {
      if (SETTINGS[i].kind == TEXT)
        fprintf(stderr, "forgo: ERROR: %s is too long\n", SETTINGS[i].env);
      else
        fprintf(stderr, "forgo: ERROR: %s must be %s, not \"%s\"\n",
                SETTINGS[i].env, WANTED[SETTINGS[i].kind], v);
      return -1;
    }
  }

  /* Only a warning: other programs' names may begin like this too */
  for (char **e = environ; *e; e++) {
    size_t len = strcspn(*e, "="), i = 0;
    if (strncmp(*e, "FORGO_AUTH_", 11) != 0)
      continue;
    while (i < NUM_SETTINGS &&
           (!SETTINGS[i].env || strlen(SETTINGS[i].env) != len ||
            strncmp(SETTINGS[i].env, *e, len) != 0))
      i++;
    if (i == NUM_SETTINGS)
      fprintf(stderr, "forgo: warning: %.*s is no setting of the server\n",
              (int)len, *e);
  }

  const char *v = getenv("FORGO_AUTH_ENCRYPTION_KEY");
  if (v && *v) {
    cfg->has_encryption_key =
        forgo_crypto_key_from_base64(v, cfg->encryption_key) == 0;
    cfg->bad_encryption_key = !cfg->has_encryption_key;
  }
  v = getenv("FORGO_AUTH_ENCRYPTION_KEY_OLD");
  if (v && *v) {
    cfg->has_old_encryption_key =
        forgo_crypto_key_from_base64(v, cfg->old_encryption_key) == 0;
    cfg->bad_encryption_key |= !cfg->has_old_encryption_key;
  }
  return 0;
}

/* ========================================================================= */
/*  OIDC Protocol Scopes                                                     */
/* ========================================================================= */

static const char *oidc_protocol_scopes[] = {"openid", "profile", "email",
                                             "offline_access", NULL};

int forgo_auth_config_is_oidc_scope(const char *name) {
  for (int i = 0; oidc_protocol_scopes[i]; i++)
    if (strcmp(oidc_protocol_scopes[i], name) == 0)
      return 1;
  return 0;
}

/* ========================================================================= */
/*  Validation                                                               */
/* ========================================================================= */

static int wrong(const char *format, const char *value) {
  fprintf(stderr, "forgo: ERROR: ");
  fprintf(stderr, format, value);
  fputc('\n', stderr);
  return -1;
}

int forgo_auth_config_validate(const ForgoAuthConfig *cfg) {
  if (cfg->port <= 0 || cfg->port > 65535)
    return wrong("port must be from 1 to 65535%s", "");
  const struct {
    const char *name;
    int seconds;
  } TIMES[] = {
      {"access_token_ttl", cfg->access_token_ttl},
      {"auth_code_ttl", cfg->auth_code_ttl},
      {"device_code_ttl", cfg->device_code_ttl},
      {"refresh_token_ttl", cfg->refresh_token_ttl},
      {"user_session_ttl", cfg->user_session_ttl},
      {"invite_ttl", cfg->invite_ttl},
      {"email_verification_ttl", cfg->email_verification_ttl},
  };
  for (size_t i = 0; i < sizeof(TIMES) / sizeof(TIMES[0]); i++)
    if (TIMES[i].seconds <= 0)
      return wrong("%s must be more than 0 seconds", TIMES[i].name);
  if (cfg->device_poll_interval < 0)
    return wrong("device_poll_interval can't be less than 0%s", "");

  if (forgo_auth_util_ip_in("127.0.0.1", cfg->trusted_proxies) < 0)
    return wrong("trusted_proxies must be addresses or networks, such as "
                 "\"127.0.0.1, 10.0.0.0/8\": %s",
                 cfg->trusted_proxies);

  /* Localhost is an obvious dev environment, and --dev says it is one. What
     anyone can read here is for neither. */
  int is_public =
      cfg->issuer[0] && !forgo_auth_config_issuer_is_loopback(cfg->issuer);
  if (is_public && (strcmp(cfg->admin_token, FORGO_AUTH_DEV_ADMIN_TOKEN) == 0 ||
                    (!cfg->dev && forgo_auth_config_admin_token_is_placeholder(
                                      cfg->admin_token))))
    return wrong("admin_token looks like a placeholder, which is unsafe with "
                 "the issuer %s. Make one with: head -c 32 /dev/urandom | "
                 "base64. For local development, use --dev instead",
                 cfg->issuer);

  if (cfg->email_webhook[0]) {
    if (strncmp(cfg->email_webhook, "http://", 7) != 0)
      return wrong("email_webhook must be an http:// URL. There is no TLS "
                   "here: send to a relay on this machine or in a private "
                   "network, which can use https%s",
                   "");
    if (strlen(cfg->email_webhook_secret) < 16)
      return wrong(
          "email_webhook needs %s, of 16 characters or more. It signs what is "
          "sent, for the receiver to check. The encryption key isn't used for "
          "that any more: a receiver that has it should forget it, and it "
          "should be changed",
          "FORGO_AUTH_EMAIL_WEBHOOK_SECRET");
  }
  return 0;
}

/* ========================================================================= */
/*  Bootstrap Safety Checks                                                  */
/* ========================================================================= */

/* Case-insensitive substring search (strcasestr is non-portable). */
static int contains_ci(const char *hay, const char *needle) {
  if (!hay || !needle || !*needle)
    return 0;
  size_t hl = strlen(hay), nl = strlen(needle);
  if (nl > hl)
    return 0;
  for (size_t i = 0; i + nl <= hl; i++) {
    size_t j = 0;
    for (; j < nl; j++) {
      char a = hay[i + j], b = needle[j];
      if (a >= 'A' && a <= 'Z')
        a = (char)(a + 32);
      if (b >= 'A' && b <= 'Z')
        b = (char)(b + 32);
      if (a != b)
        break;
    }
    if (j == nl)
      return 1;
  }
  return 0;
}

/* Single source of truth for placeholder patterns — referenced by name from
   the header so other libraries (or future CLI tools) can iterate the same
   list. Substring match, case-insensitive. */
const char *const FORGO_AUTH_PLACEHOLDER_TOKEN_PATTERNS[] = {
    "change-me",  "change_me",  "changeme",   "your-token",
    "your_token", "your-admin", "replace-me", "replace_me",
    "<your",      "<token",     NULL,
};

int forgo_auth_config_admin_token_is_placeholder(const char *token) {
  if (!token || !*token)
    return 0;
  for (int i = 0; FORGO_AUTH_PLACEHOLDER_TOKEN_PATTERNS[i]; i++)
    if (contains_ci(token, FORGO_AUTH_PLACEHOLDER_TOKEN_PATTERNS[i]))
      return 1;
  return 0;
}

int forgo_auth_config_issuer_is_loopback(const char *issuer) {
  if (!issuer || !*issuer)
    return 0;
  /* Match http://localhost, http://127.0.0.1, http://[::1] (any port/path).
     We intentionally only treat plain http as loopback — https implies a
     real deployment even if the hostname happens to be localhost. */
  static const char *prefixes[] = {"http://localhost", "http://127.0.0.1",
                                   "http://[::1]", NULL};
  for (int i = 0; prefixes[i]; i++) {
    size_t pl = strlen(prefixes[i]);
    if (strncmp(issuer, prefixes[i], pl) == 0) {
      char next = issuer[pl];
      /* Must be end-of-string, port separator, or path separator. */
      if (next == '\0' || next == ':' || next == '/')
        return 1;
    }
  }
  return 0;
}
