/*
    forgo_auth_records.c
    --------------------
    Clients and domains as JSON.
*/

#include "forgo_auth_records.h"
#include "forgo_auth_config.h"
#include "forgo_auth_store_rules.h"
#include "forgo_auth_util.h"
#include "forgo_base64url.h"
#include "forgo_crypto.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ========================================================================= */
/*  One record                                                               */
/* ========================================================================= */

static int refuse(char *why, size_t cap, const char *format, ...) {
  va_list args;
  va_start(args, format);
  vsnprintf(why, cap, format, args);
  va_end(args);
  return -1;
}

/* A string that must fit whole. Leaves out as it is if there is none. */
static int read_text(const char *json, const char *key, char *out, size_t cap,
                     char *why, size_t why_cap) {
  const char *value = forgo_json_find(json, key);
  if (!value)
    return 0;
  char text[FORGO_AUTH_STORE_MAX_URI + 2];
  if (*value != '"' || !forgo_json_str(value, text, sizeof(text)))
    return refuse(why, why_cap, "%s isn't a string", key);
  if (strlen(text) >= cap)
    return refuse(why, why_cap, "%s is too long", key);
  snprintf(out, cap, "%s", text);
  return 0;
}

static int read_scopes(ForgoAuthStoreClient *c, const char *json) {
  const char *list = forgo_json_find(json, "allowed_scopes");
  if (!list)
    return 0;
  c->allowed_scopes[0] = '\0';
  const char *p = forgo_json_first(list);
  for (; p && *p == '"'; p = forgo_json_next(p)) {
    char word[FORGO_AUTH_STORE_MAX_SCOPE_NAME + 1];
    if (!forgo_json_str(p, word, sizeof(word)) ||
        !forgo_auth_store_name_ok(word, FORGO_AUTH_STORE_MAX_SCOPE_NAME) ||
        forgo_auth_util_add_word(c->allowed_scopes, sizeof(c->allowed_scopes),
                                 word) != 0)
      return -1;
  }
  return *list == '[' && !p ? 0 : -1;
}

static int read_grants(ForgoAuthStoreClient *c, const char *json) {
  static const struct {
    const char *name;
    int bit;
  } GRANTS[] = {
      {"authorization_code", FORGO_AUTH_CONFIG_GRANT_AUTHORIZATION_CODE},
      {"client_credentials", FORGO_AUTH_CONFIG_GRANT_CLIENT_CREDENTIALS},
      {"device_code", FORGO_AUTH_CONFIG_GRANT_DEVICE_CODE},
      {"token_exchange", FORGO_AUTH_CONFIG_GRANT_TOKEN_EXCHANGE},
      {"refresh_token", 0}, /* comes with the others */
  };
  const size_t NUM = sizeof(GRANTS) / sizeof(GRANTS[0]);
  const char *list = forgo_json_find(json, "grant_types");
  if (!list)
    return 0;
  c->grant_types = 0;
  const char *p = forgo_json_first(list);
  for (; p && *p == '"'; p = forgo_json_next(p)) {
    char word[32];
    size_t i = 0;
    if (!forgo_json_str(p, word, sizeof(word)))
      return -1;
    while (i < NUM && strcmp(GRANTS[i].name, word) != 0)
      i++;
    if (i == NUM)
      return -1;
    c->grant_types |= GRANTS[i].bit;
  }
  return *list == '[' && !p ? 0 : -1;
}

/* Codes are sent there, by a browser: an absolute URI without a fragment (RFC
   6749 section 3.1.2), and none that is a script. */
static int is_redirect_uri(const char *uri) {
  static const char *const SCRIPTS[] = {"javascript", "data", "vbscript",
                                        "blob", "file"};
  size_t scheme = strcspn(uri, ":");
  if (!uri[scheme] || scheme == 0)
    return 0;
  for (size_t i = 0; i < sizeof(SCRIPTS) / sizeof(SCRIPTS[0]); i++)
    if (strlen(SCRIPTS[i]) == scheme &&
        strncasecmp(uri, SCRIPTS[i], scheme) == 0)
      return 0;
  for (const char *p = uri; *p; p++)
    if (*p <= ' ' || *p > '~' || *p == '#')
      return 0;
  return 1;
}

int forgo_auth_records_read_client(ForgoAuthStoreClient *c, const char *json,
                                   char *why, size_t cap) {
  /* Names of endpoints below /oauth/, where each client has some too */
  static const char *const RESERVED[] = {"authorize",  "token",  "revoke",
                                         "introspect", "device", "userinfo",
                                         "oauth"};
  if (!c->client_id[0]) {
    if (read_text(json, "client_id", c->client_id, sizeof(c->client_id), why,
                  cap) != 0)
      return -1;
    if (!c->client_id[0])
      return refuse(why, cap, "client_id required");
    if (!forgo_auth_store_name_ok(c->client_id, sizeof(c->client_id)) ||
        strpbrk(c->client_id, "/?#%"))
      return refuse(why, cap, "invalid client_id");
    for (size_t i = 0; i < sizeof(RESERVED) / sizeof(RESERVED[0]); i++)
      if (strcmp(c->client_id, RESERVED[i]) == 0)
        return refuse(why, cap, "client_id '%s' is reserved", c->client_id);
  }

  char secret[256] = "";
  if (read_text(json, "client_secret", secret, sizeof(secret), why, cap) != 0 ||
      read_text(json, "redirect_uri", c->redirect_uri, sizeof(c->redirect_uri),
                why, cap) != 0 ||
      read_text(json, "domain_id", c->domain_id, sizeof(c->domain_id), why,
                cap) != 0 ||
      read_text(json, "description", c->description, sizeof(c->description),
                why, cap) != 0)
    return -1;
  if (c->redirect_uri[0] && !is_redirect_uri(c->redirect_uri))
    return refuse(why, cap, "invalid redirect_uri");
  if (read_scopes(c, json) != 0)
    return refuse(why, cap, "allowed_scopes: not a list of names, or too long");
  if (read_grants(c, json) != 0)
    return refuse(why, cap, "unknown grant_types");
  if (c->grant_types == 0)
    c->grant_types = FORGO_AUTH_CONFIG_GRANT_AUTHORIZATION_CODE;

  /* One that is made public has no secret any more */
  if (forgo_json_find_flag(json, "confidential", &c->confidential) ==
      FORGO_JSON_WRONG_TYPE)
    return refuse(why, cap, "confidential must be true or false");
  if (!c->confidential) {
    c->has_secret = 0;
    memset(c->secret_hash, 0, sizeof(c->secret_hash));
  }
  if (secret[0]) {
    forgo_crypto_sha256(secret, strlen(secret), c->secret_hash);
    forgo_crypto_wipe(secret, sizeof(secret));
    c->has_secret = c->confidential = 1;
  }
  if (c->grant_types & (FORGO_AUTH_CONFIG_GRANT_CLIENT_CREDENTIALS |
                        FORGO_AUTH_CONFIG_GRANT_TOKEN_EXCHANGE))
    c->confidential = 1;
  if (c->confidential && !c->has_secret) {
    refuse(why, cap, "confidential client '%s' has no secret", c->client_id);
    return 1;
  }
  return 0;
}

int forgo_auth_records_read_domain(ForgoAuthStoreDomain *d, const char *json,
                                   char *why, size_t cap) {
  if (!d->domain_id[0]) {
    if (read_text(json, "domain_id", d->domain_id, sizeof(d->domain_id), why,
                  cap) != 0)
      return -1;
    if (!d->domain_id[0])
      return refuse(why, cap, "domain_id required");
    if (!forgo_auth_store_name_ok(d->domain_id, sizeof(d->domain_id)))
      return refuse(why, cap, "invalid domain_id");
  }
  const struct {
    const char *key;
    char *out;
    size_t size;
  } TEXTS[] = {
      {"display_name", d->display_name, sizeof(d->display_name)},
      {"description", d->description, sizeof(d->description)},
      {"audience_url", d->audience_url, sizeof(d->audience_url)},
      {"icon_url", d->icon_url, sizeof(d->icon_url)},
      {"default_role", d->default_role, sizeof(d->default_role)},
  };
  for (size_t i = 0; i < sizeof(TEXTS) / sizeof(TEXTS[0]); i++)
    if (read_text(json, TEXTS[i].key, TEXTS[i].out, TEXTS[i].size, why, cap) !=
        0)
      return -1;
  if (forgo_json_find_flag(json, "discoverable", &d->discoverable) ==
      FORGO_JSON_WRONG_TYPE)
    return refuse(why, cap, "discoverable must be true or false");
  if (forgo_auth_store_read_rules(d, json, why, cap) != 0)
    return -1;
  /* It would give nothing */
  if (d->default_role[0] && d->num_roles > 0 &&
      !forgo_auth_store_find_role(d, d->default_role))
    return refuse(why, cap, "default_role '%s' is no role of the domain",
                  d->default_role);
  return 0;
}

/* ========================================================================= */
/*  The configuration file                                                   */
/* ========================================================================= */

/* What the file has, all of it read before anything is changed */
typedef struct {
  ForgoAuthStoreClient *clients;
  ForgoAuthStoreDomain *domains;
  int num_clients, num_domains;
} File;

static int list_length(const char *list) {
  int n = 0;
  for (const char *p = list ? forgo_json_first(list) : NULL; p && *p;
       p = forgo_json_next(p))
    n++;
  return n;
}

static int find_client(const File *f, const char *id) {
  for (int i = 0; i < f->num_clients; i++)
    if (strcmp(f->clients[i].client_id, id) == 0)
      return i;
  return -1;
}

static int find_domain(const File *f, const char *id) {
  for (int i = 0; i < f->num_domains; i++)
    if (strcmp(f->domains[i].domain_id, id) == 0)
      return i;
  return -1;
}

/* A domain can name its clients, as well as a client its domain */
static int read_domain_clients(File *f, int domain, const char *entry) {
  const char *list = forgo_json_find(entry, "client_ids");
  for (const char *p = list ? forgo_json_first(list) : NULL; p && *p == '"';
       p = forgo_json_next(p)) {
    char id[FORGO_AUTH_STORE_MAX_ID];
    if (!forgo_json_str(p, id, sizeof(id)))
      return -1;
    int i = find_client(f, id);
    if (i >= 0 && !f->clients[i].domain_id[0])
      snprintf(f->clients[i].domain_id, sizeof(f->clients[i].domain_id), "%s",
               f->domains[domain].domain_id);
  }
  return 0;
}

static void warn_unknown_scopes(const ForgoAuthStoreClient *c,
                                const ForgoAuthStoreDomain *d) {
  char words[FORGO_AUTH_STORE_MAX_SCOPE];
  snprintf(words, sizeof(words), "%s", c->allowed_scopes);
  char *saveptr = NULL;
  for (char *tok = strtok_r(words, " ", &saveptr); tok;
       tok = strtok_r(NULL, " ", &saveptr)) {
    int known = forgo_auth_config_is_oidc_scope(tok);
    for (int i = 0; i < d->num_scopes; i++)
      known |= strcmp(d->scopes[i].name, tok) == 0;
    if (!known)
      fprintf(stderr,
              "forgo: warning: client '%s' has the scope '%s', which domain "
              "'%s' doesn't define\n",
              c->client_id, tok, d->domain_id);
  }
}

/* A name that nobody knows is a mistake, and what it was to set would be
   missed. Those that begin with _ are comments. */
static int check_names(const char *entry, const char *const *known, char *why,
                       size_t cap) {
  char key[64] = "";
  while (*entry == '{' || key[0]) {
    if (forgo_json_next_member(&entry, key, sizeof(key)) != 1)
      break;
    size_t i = 0;
    while (known[i] && strcmp(known[i], key) != 0)
      i++;
    if (!known[i] && key[0] != '_')
      return refuse(why, cap, "unknown setting \"%s\"", key);
  }
  return 0;
}

static int read_file(File *f, const char *json, int is_public, char *why,
                     size_t cap) {
  /* default_role of a client is of older versions, and has no effect */
  static const char *const CLIENT[] = {"client_id",    "client_secret",
                                       "redirect_uri", "confidential",
                                       "grant_types",  "allowed_scopes",
                                       "domain_id",    "description",
                                       "default_role", NULL};
  static const char *const DOMAIN[] = {
      "domain_id", "display_name", "description",  "audience_url",
      "icon_url",  "default_role", "discoverable", "members_only",
      "scopes",    "roles",        "links",        "client_ids",
      NULL};
  char reason[256];
  const char *clients = forgo_json_find(json, "clients"),
             *domains = forgo_json_find(json, "domains");
  if ((clients && *clients != '[') || (domains && *domains != '['))
    return refuse(why, cap, "clients or domains isn't a list");
  f->clients = calloc((size_t)list_length(clients) + 1, sizeof(*f->clients));
  f->domains = calloc((size_t)list_length(domains) + 1, sizeof(*f->domains));
  if (!f->clients || !f->domains)
    return refuse(why, cap, "out of memory");

  for (const char *p = clients ? forgo_json_first(clients) : NULL; p && *p;
       p = forgo_json_next(p)) {
    ForgoAuthStoreClient *c = &f->clients[f->num_clients];
    if (check_names(p, CLIENT, reason, sizeof(reason)) != 0 ||
        forgo_auth_records_read_client(c, p, reason, sizeof(reason)) != 0)
      return refuse(why, cap, "client %d: %s", f->num_clients + 1, reason);
    char secret[256];
    forgo_json_find_string(p, "client_secret", secret, sizeof(secret));
    int bad = is_public && forgo_auth_config_admin_token_is_placeholder(secret);
    forgo_crypto_wipe(secret, sizeof(secret));
    if (bad)
      return refuse(why, cap, "the secret of client '%s' is a placeholder",
                    c->client_id);
    if (find_client(f, c->client_id) >= 0)
      return refuse(why, cap, "client '%s' is there twice", c->client_id);
    f->num_clients++;
  }
  for (const char *p = domains ? forgo_json_first(domains) : NULL; p && *p;
       p = forgo_json_next(p)) {
    ForgoAuthStoreDomain *d = &f->domains[f->num_domains];
    if (check_names(p, DOMAIN, reason, sizeof(reason)) != 0 ||
        forgo_auth_records_read_domain(d, p, reason, sizeof(reason)) != 0)
      return refuse(why, cap, "domain %d: %s", f->num_domains + 1, reason);
    if (find_domain(f, d->domain_id) >= 0)
      return refuse(why, cap, "domain '%s' is there twice", d->domain_id);
    if (!d->display_name[0])
      snprintf(d->display_name, sizeof(d->display_name), "%s", d->domain_id);
    f->num_domains++;
    if (read_domain_clients(f, f->num_domains - 1, p) != 0)
      return refuse(why, cap, "domain '%s': client_ids", d->domain_id);
  }
  return 0;
}

/* That is a way to set it up, but more often it was forgotten */
static void warn_no_default_role(const ForgoAuthStoreDomain *d) {
  if (d->num_roles > 0 && !d->default_role[0] && !d->members_only)
    fprintf(stderr,
            "forgo: warning: domain '%s' has roles but no default_role: users "
            "who weren't given a role get none of its scopes\n",
            d->domain_id);
}

/* Every client needs a domain, from the file or in the store */
static int check_domains(ForgoAuthStore *st, const File *f, char *why,
                         size_t cap) {
  for (int i = 0; i < f->num_domains; i++)
    warn_no_default_role(&f->domains[i]);
  for (int i = 0; i < f->num_clients; i++) {
    const ForgoAuthStoreClient *c = &f->clients[i];
    if (!c->domain_id[0])
      return refuse(why, cap,
                    "client '%s' has no domain_id: every client must belong to "
                    "a domain",
                    c->client_id);
    int d = find_domain(f, c->domain_id);
    if (d >= 0)
      warn_unknown_scopes(c, &f->domains[d]);
    else if (!st->ops->find_domain(st, c->domain_id))
      return st->failed
                 ? refuse(why, cap, "the store failed")
                 : refuse(why, cap, "client '%s': there is no domain '%s'",
                          c->client_id, c->domain_id);
  }
  return 0;
}

/* What the store remembers of an entry: a hash of what it says. Its layout in
   the file doesn't count. One of c and d is NULL. */
static int entry_hash(const ForgoAuthStoreClient *c,
                      const ForgoAuthStoreDomain *d, char out[48]) {
  if (!c && !d)
    return -1;
  size_t cap = sizeof(ForgoAuthStoreDomain) * 6;
  char *text = malloc(cap), *rules = d ? forgo_auth_store_rules_json(d) : NULL;
  int ok = text && (rules || !d);
  if (ok) {
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, text, cap);
    forgo_json_write_arr_open(&w);
    if (c) {
      char secret[48] = "";
      if (c->has_secret)
        forgo_base64url_encode(c->secret_hash, 32, secret, sizeof(secret));
      forgo_json_write_str(&w, secret);
      forgo_json_write_str(&w, c->redirect_uri);
      forgo_json_write_int(&w, c->confidential);
      forgo_json_write_int(&w, c->grant_types);
      forgo_json_write_str(&w, c->allowed_scopes);
      forgo_json_write_str(&w, c->domain_id);
      forgo_json_write_str(&w, c->description);
    } else {
      forgo_json_write_str(&w, d->display_name);
      forgo_json_write_str(&w, d->description);
      forgo_json_write_str(&w, d->audience_url);
      forgo_json_write_str(&w, d->icon_url);
      forgo_json_write_str(&w, d->default_role);
      forgo_json_write_int(&w, d->discoverable);
      forgo_json_write_str(&w, rules);
    }
    forgo_json_write_arr_close(&w);
    ok = forgo_json_writer_ok(&w);
    uint8_t hash[32];
    forgo_crypto_sha256(text, strlen(text), hash);
    forgo_base64url_encode(hash, sizeof(hash), out, 48);
  }
  free(text);
  free(rules);
  return ok ? 0 : -1;
}

#define CLIENT_SETTING "file:client:"
#define DOMAIN_SETTING "file:domain:"

/* The version of a domain that is there, but whose rules can't be read, so that
   it isn't found. 0 if there is none, or -1. */
static int unreadable_version(ForgoAuthStore *st, const char *id) {
  enum { MAX = 256 };
  ForgoAuthStoreDomain *all = calloc(MAX, sizeof(*all));
  int n = all ? st->ops->list_domains(st, all, MAX) : -1, version = 0;
  for (int i = 0; i < n; i++)
    if (all[i].unreadable && strcmp(all[i].domain_id, id) == 0)
      version = all[i].version;
  free(all);
  return n < 0 ? -1 : version;
}

/* Save an entry unless the store took it before. One of c and d is NULL.
   Returns 1 if it was saved, 0 if there was nothing to do, or -1. */
static int take_entry(ForgoAuthStore *st, ForgoAuthStoreClient *c,
                      ForgoAuthStoreDomain *d, int again) {
  if (!c && !d)
    return -1;
  char name[FORGO_AUTH_STORE_MAX_SETTING_NAME], hash[48];
  char before[FORGO_AUTH_STORE_MAX_SETTING];
  snprintf(name, sizeof(name), "%s%s", c ? CLIENT_SETTING : DOMAIN_SETTING,
           c ? c->client_id : d->domain_id);
  if (entry_hash(c, d, hash) != 0)
    return -1;
  for (int tries = 0; tries < 20; tries++) {
    /* The record first: if another server takes the entry now, and an admin
       changes the record after that, saving it here fails */
    if (c) {
      const ForgoAuthStoreClient *now = st->ops->find_client(st, c->client_id);
      c->version = now ? now->version : 0;
    } else {
      const ForgoAuthStoreDomain *now = st->ops->find_domain(st, d->domain_id);
      d->version = now ? now->version : 0;
      d->created_at = now ? now->created_at : time(NULL);
      if (!now && !st->failed)
        d->version = unreadable_version(st, d->domain_id);
    }
    if (st->failed ||
        st->ops->get_setting(st, name, before, sizeof(before)) < 0)
      return -1;
    if (strcmp(before, hash) == 0 && !(again && d && d->version == 0))
      return 0;
    int rc = c ? st->ops->put_client(st, c) : st->ops->put_domain(st, d);
    if (rc < 0)
      return -1;
    if (rc == 0 && (strcmp(before, hash) == 0 ||
                    st->ops->set_setting(st, name, hash, before) == 0))
      return 1;
  }
  return -1;
}

/* The same for a client. One that is new or changed needs its domain: if an
   admin removed that, it is set up again. */
static int take_client(ForgoAuthStore *st, File *f, ForgoAuthStoreClient *c) {
  char name[FORGO_AUTH_STORE_MAX_SETTING_NAME], hash[48];
  char before[FORGO_AUTH_STORE_MAX_SETTING];
  int d = find_domain(f, c->domain_id);
  snprintf(name, sizeof(name), "%s%s", CLIENT_SETTING, c->client_id);
  if (entry_hash(c, NULL, hash) != 0 ||
      st->ops->get_setting(st, name, before, sizeof(before)) < 0)
    return -1;
  if (d >= 0 && strcmp(before, hash) != 0) {
    int again = take_entry(st, NULL, &f->domains[d], 1);
    if (again < 0)
      return -1;
    if (again > 0)
      fprintf(stderr,
              "forgo: domain '%s' was removed by an admin. It is set up again, "
              "for client '%s' of the configuration file\n",
              c->domain_id, c->client_id);
  }
  return take_entry(st, c, NULL, 0);
}

/* Remove what the store took from the file and isn't there any more. */
static int remove_gone(ForgoAuthStore *st, const File *f, int clients,
                       int *removed) {
  const char *prefix = clients ? CLIENT_SETTING : DOMAIN_SETTING;
  char name[FORGO_AUTH_STORE_MAX_SETTING_NAME] = "", next[sizeof(name)],
       value[FORGO_AUTH_STORE_MAX_SETTING];
  int rc;
  while ((rc = st->ops->next_setting(st, prefix, name, next, sizeof(next))) ==
         1) {
    memcpy(name, next, sizeof(name));
    const char *id = name + strlen(prefix);
    if ((clients ? find_client(f, id) : find_domain(f, id)) >= 0)
      continue;
    int there;
    if (clients) {
      there = st->ops->find_client(st, id) != NULL;
      if (!there && st->failed)
        return -1;
      if (there && st->ops->remove_client(st, id) != 0 &&
          st->ops->find_client(st, id))
        return -1;
    } else {
      there = st->ops->find_domain(st, id) != NULL ||
              (!st->failed && unreadable_version(st, id) != 0);
      if (st->failed)
        return -1;
      ForgoAuthStoreClient other;
      int others = there ? st->ops->list_clients(st, id, &other, 1) : 0;
      if (others > 0) {
        fprintf(stderr,
                "forgo: warning: domain '%s' isn't in the configuration file "
                "any more, but clients were added to it, such as '%s'. It "
                "stays until it is removed by the admin API\n",
                id, other.client_id);
        continue;
      }
      if (others < 0 || (there && st->ops->remove_domain(st, id, NULL) != 0 &&
                         (st->failed || st->ops->find_domain(st, id))))
        return -1;
    }
    if (there) {
      (*removed)++;
      fprintf(stderr,
              "forgo: %s '%s' is removed: it isn't in the configuration file "
              "any more\n",
              clients ? "client" : "domain", id);
    }
    if (st->ops->get_setting(st, name, value, sizeof(value)) == 1)
      st->ops->set_setting(st, name, "", value);
  }
  return rc;
}

/* The first time there is a file: what is in the store and not in the file may
   have been removed from it with an older version, which had no effect. */
static void warn_strangers(ForgoAuthStore *st, const File *f) {
  char name[FORGO_AUTH_STORE_MAX_SETTING_NAME];
  if (st->ops->next_setting(st, "file:", "", name, sizeof(name)) != 0)
    return;
  ForgoAuthStoreClient *list = calloc(256, sizeof(*list));
  int n = list ? st->ops->list_clients(st, NULL, list, 256) : 0;
  for (int i = 0; i < n; i++)
    if (find_client(f, list[i].client_id) < 0)
      fprintf(
          stderr,
          "forgo: warning: client '%s' is in the store, but not in the "
          "configuration file. If it isn't needed, remove it with the admin "
          "API\n",
          list[i].client_id);
  free(list);
}

int forgo_auth_records_import(ForgoAuthStore *st, const char *file,
                              int is_public, ForgoAuthRecordsImport *done,
                              char *why, size_t cap) {
  File f = {0};
  memset(done, 0, sizeof(*done));
  st->failed = 0; /* a record that isn't found may only be out of reach */
  int rc = read_file(&f, file, is_public, why, cap);
  if (rc == 0)
    rc = check_domains(st, &f, why, cap);
  if (rc == 0) {
    warn_strangers(st, &f);
    int n = 0;
    for (int i = 0; n >= 0 && i < f.num_domains; i++) {
      n = take_entry(st, NULL, &f.domains[i], 0);
      done->saved += n > 0;
    }
    for (int i = 0; n >= 0 && i < f.num_clients; i++) {
      n = take_client(st, &f, &f.clients[i]);
      done->saved += n > 0;
    }
    if (n < 0 || remove_gone(st, &f, 1, &done->removed) != 0 ||
        remove_gone(st, &f, 0, &done->removed) != 0)
      rc = refuse(why, cap, "the store failed");
    done->clients = f.num_clients;
    done->domains = f.num_domains;
  }
  free(f.clients);
  free(f.domains);
  return rc;
}

/* Domains without an audience_url have the issuer as audience: a token for one
   is as good at the others. */
static void warn_same_audience(const ForgoAuthStoreDomain *d, int n) {
  for (int i = 0; d && i < n; i++)
    for (int j = 0; j < i; j++)
      if (strcmp(d[i].audience_url, d[j].audience_url) == 0) {
        fprintf(stderr,
                "forgo: warning: domains '%s' and '%s' have the same "
                "audience%s: applications of one can't tell that a token is "
                "for the other. Give each its own audience_url\n",
                d[j].domain_id, d[i].domain_id,
                d[i].audience_url[0] ? "" : ", the issuer");
        return;
      }
}

int forgo_auth_records_warn(ForgoAuthStore *st) {
  enum { MAX = 256 };
  ForgoAuthStoreClient *clients = calloc(MAX, sizeof(*clients));
  ForgoAuthStoreDomain *domains = calloc(MAX, sizeof(*domains));
  int n = clients ? st->ops->list_clients(st, "", clients, MAX) : -1;
  int m = domains ? st->ops->list_domains(st, domains, MAX) : -1;
  for (int i = 0; i < n; i++)
    fprintf(stderr,
            "forgo: warning: client '%s' belongs to no domain, so nobody can "
            "log in through it. Set its domain_id with the admin API\n",
            clients[i].client_id);
  warn_same_audience(domains, m);
  free(clients);
  free(domains);
  return n < 0 || m < 0 ? -1 : 0;
}

/* ========================================================================= */
/*  Roles of older versions                                                  */
/* ========================================================================= */

/* The one domain a role is of, or "": the one that defines it, or that its
   name begins with ("shop:editor"). */
static const char *domain_of_role(const ForgoAuthStoreDomain *domains, int n,
                                  const char *role) {
  const char *found = "", *named = "";
  int count = 0;
  for (int i = 0; i < n; i++) {
    size_t len = strlen(domains[i].domain_id);
    int is_named =
        strncmp(role, domains[i].domain_id, len) == 0 && role[len] == ':';
    if (is_named)
      named = domains[i].domain_id;
    if (forgo_auth_store_find_role(&domains[i], role)) {
      if (is_named)
        return named;
      found = domains[i].domain_id;
      count++;
    }
  }
  return count == 1 ? found : count == 0 ? named : "";
}

int forgo_auth_records_assign_old_roles(ForgoAuthStore *st) {
  enum { MAX_DOMAINS = 256, MAX_ROLES = 1024 };
  ForgoAuthStoreUserRole one;
  int n = st->ops->list_user_roles(st, NULL, "", &one, 1);
  if (n <= 0)
    return n;

  ForgoAuthStoreDomain *domains = calloc(MAX_DOMAINS, sizeof(*domains));
  ForgoAuthStoreUserRole *roles = calloc(MAX_ROLES, sizeof(*roles));
  int num = domains ? st->ops->list_domains(st, domains, MAX_DOMAINS) : -1;
  int left = 0, moved = 1;
  /* Those that stay are at the front of the list again: go on while others are
     behind them */
  while (num >= 0 && roles && moved > 0) {
    n = st->ops->list_user_roles(st, NULL, "", roles, MAX_ROLES);
    moved = 0;
    left = n;
    for (int i = 0; i < n; i++) {
      const char *id = domain_of_role(domains, num, roles[i].role_name);
      if (id[0] &&
          st->ops->add_user_role(st, roles[i].user_id, id,
                                 roles[i].role_name) >= 0 &&
          st->ops->remove_user_role(st, roles[i].user_id, "",
                                    roles[i].role_name) == 0) {
        moved++;
        left--;
      }
    }
    if (n < MAX_ROLES)
      break;
  }
  int ok = num >= 0 && roles && n >= 0;
  if (ok && left > 0)
    fprintf(stderr,
            "forgo: warning: %d or more roles that users were given are of no "
            "domain, or of several, and give nothing. The first is '%s' of "
            "user %s. Assign them again in the domain they are meant for\n",
            left, roles[0].role_name, roles[0].user_id);
  free(domains);
  free(roles);
  return ok ? 0 : -1;
}
