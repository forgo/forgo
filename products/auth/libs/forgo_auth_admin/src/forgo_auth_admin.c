/*
    forgo_auth_admin.c
    -------------
    Admin REST API implementation for forgo-auth-server.

    All functions take parsed request data and return JSON strings.
    Changes go to the store, and only there.
*/

#define _POSIX_C_SOURCE 200809L

#include "forgo_auth_admin.h"
#include "forgo_auth_oauth.h"
#include "forgo_auth_records.h"
#include "forgo_auth_store_rules.h"
#include "forgo_auth_util.h"
#include "forgo_json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "forgo_base64url.h"
#include "forgo_crypto.h"

/* ========================================================================= */
/*  JSON Helpers (built on forgo_auth_util primitives) */
/* ========================================================================= */

/* {"ok":true,"<key>":"<value>"} */
static void json_ok_with(char *json, size_t cap, const char *key,
                         const char *value) {
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_bool(&w, "ok", 1);
  forgo_json_write_kv_str(&w, key, value);
  forgo_json_write_obj_close(&w);
}

/* ========================================================================= */
/*  Slug / ID Validation                                                     */
/* ========================================================================= */

/* Validate kebab-case format: 1-128 chars, [a-z0-9]([a-z0-9-]*[a-z0-9])? */
static int validate_slug_format(const char *id, size_t maxlen, char *reason,
                                size_t reason_cap) {
  if (!id || !*id) {
    snprintf(reason, reason_cap, "required");
    return -1;
  }
  size_t len = strlen(id);
  if (len < 1 || len > maxlen) {
    snprintf(reason, reason_cap, "must be 1-%zu characters", maxlen);
    return -1;
  }
  /* Must start with alphanumeric */
  if (!((id[0] >= 'a' && id[0] <= 'z') || (id[0] >= '0' && id[0] <= '9'))) {
    snprintf(reason, reason_cap, "must start with a lowercase letter or digit");
    return -1;
  }
  /* Must end with alphanumeric */
  if (!((id[len - 1] >= 'a' && id[len - 1] <= 'z') ||
        (id[len - 1] >= '0' && id[len - 1] <= '9'))) {
    snprintf(reason, reason_cap, "must end with a lowercase letter or digit");
    return -1;
  }
  /* Only lowercase letters, digits, hyphens */
  for (size_t i = 0; i < len; i++) {
    char c = id[i];
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
      snprintf(reason, reason_cap,
               "only lowercase letters, digits, and hyphens allowed");
      return -1;
    }
  }
  return 0;
}

/* ========================================================================= */
/*  Entity Serialization Helpers                                             */
/* ========================================================================= */

const char *forgo_auth_admin_user_status_name(int status) {
  switch (status) {
  case FORGO_AUTH_STORE_USER_PENDING:
    return "pending";
  case FORGO_AUTH_STORE_USER_ACTIVE:
    return "active";
  case FORGO_AUTH_STORE_USER_DISABLED:
    return "disabled";
  case FORGO_AUTH_STORE_USER_EMAIL_UNVERIFIED:
    return "email_unverified";
  case FORGO_AUTH_STORE_USER_SETUP_REQUIRED:
    return "setup_required";
  default:
    return "unknown";
  }
}

void forgo_auth_admin_json_write_user(ForgoJsonWriter *w,
                                      const ForgoAuthStoreUser *u) {
  forgo_json_write_obj_open(w);
  forgo_json_write_kv_str(w, "user_id", u->user_id);
  forgo_json_write_kv_str(w, "username", u->username);
  forgo_json_write_kv_str(w, "display_name", u->display_name);
  forgo_json_write_kv_int(w, "status", u->status);
  forgo_json_write_kv_str(w, "status_name",
                          forgo_auth_admin_user_status_name(u->status));
  forgo_json_write_kv_bool(w, "email_verified", u->email_verified);
  forgo_json_write_kv_bool(w, "has_email", u->has_email);
  forgo_json_write_kv_bool(w, "has_totp", u->totp_secret_enc_len > 0 ? 1 : 0);
  forgo_json_write_kv_long(w, "created_at", (long)u->created_at);
  forgo_json_write_obj_close(w);
}

void forgo_auth_admin_json_write_audit_event(
    ForgoJsonWriter *w, const ForgoAuthStoreAuditEvent *e) {
  forgo_json_write_obj_open(w);
  forgo_json_write_kv_int(w, "seq", e->seq);
  forgo_json_write_kv_long(w, "timestamp", (long)e->timestamp);
  forgo_json_write_kv_str(w, "event", e->event);
  forgo_json_write_kv_str(w, "actor_id", e->actor_id);
  forgo_json_write_kv_str(w, "actor_type", e->actor_type);
  forgo_json_write_kv_str(w, "target_id", e->target_id);
  forgo_json_write_kv_str(w, "ip", e->ip);
  forgo_json_write_kv_str(w, "detail", e->detail);
  forgo_json_write_kv_int(w, "severity", e->severity);
  forgo_json_write_obj_close(w);
}

/* ========================================================================= */
/*  Authentication                                                           */
/* ========================================================================= */

int forgo_auth_admin_verify_token(const ForgoAuthAdminCtx *ctx,
                                  const char *bearer_token) {
  if (!ctx->config->admin_token[0])
    return -1;
  if (!bearer_token || !*bearer_token)
    return -1;

  /* Compare at fixed length to avoid leaking token length via timing.
     Both buffers are padded to 256 bytes so the comparison time is
     independent of the actual token lengths. */
  char padded_exp[256], padded_act[256];
  memset(padded_exp, 0, sizeof(padded_exp));
  memset(padded_act, 0, sizeof(padded_act));

  size_t elen = strlen(ctx->config->admin_token);
  size_t alen = strlen(bearer_token);
  if (elen > sizeof(padded_exp) - 1)
    elen = sizeof(padded_exp) - 1;
  if (alen > sizeof(padded_act) - 1)
    alen = sizeof(padded_act) - 1;
  memcpy(padded_exp, ctx->config->admin_token, elen);
  memcpy(padded_act, bearer_token, alen);

  return forgo_auth_util_constant_time_compare(padded_exp, padded_act,
                                               sizeof(padded_exp) - 1);
}

/* ========================================================================= */
/*  Answers                                                                  */
/* ========================================================================= */

static int answer_error(char *json, size_t cap, int status, const char *text) {
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_str(&w, "error", text);
  forgo_json_write_obj_close(&w);
  return status;
}

static int answer_ok(char *json, size_t cap, int status, const char *key,
                     const char *val) {
  json_ok_with(json, cap, key, val);
  return status;
}

/* The status, if all of the answer fitted: half of one isn't JSON. */
static int finish(const ForgoJsonWriter *w, char *json, size_t cap) {
  return forgo_json_writer_ok(w)
             ? 200
             : answer_error(json, cap, 500, "the answer is too long");
}

static int store_failed(char *json, size_t cap) {
  return answer_error(json, cap, 500, "not saved");
}

static int not_read(const ForgoAuthAdminCtx *ctx, char *json, size_t cap) {
  return ctx->store->failed
             ? answer_error(json, cap, 500, "the store failed")
             : answer_error(json, cap, 400, "this can't be searched for");
}

/* A text of a request that is saved. Returns 0, also with "" if it isn't there,
   or 400 with the answer in json: a part of it would be something else. */
static int read_text(const char *body, const char *key, char *out, size_t size,
                     char *json, size_t cap) {
  int rc = forgo_json_find_text(body, key, out, size);
  if (rc == 0 || rc == -1)
    return 0;
  char text[128];
  snprintf(text, sizeof(text),
           rc == FORGO_JSON_TOO_LONG ? "%s is too long" : "%s must be a text",
           key);
  return answer_error(json, cap, 400, text);
}

/* When others change the same record all the time */
#define MAX_TRIES 20
static int too_busy(char *json, size_t cap) {
  return answer_error(json, cap, 409, "changed by others at the same time");
}

static void write_page(ForgoJsonWriter *w, const ForgoAuthStoreListQuery *q,
                       int total) {
  forgo_json_write_kv_int(w, "total", total);
  forgo_json_write_kv_int(w, "offset", q ? q->offset : 0);
  forgo_json_write_kv_int(w, "limit", q && q->limit > 0 ? q->limit : 50);
}

/* ========================================================================= */
/*  Client CRUD                                                              */
/* ========================================================================= */

int forgo_auth_admin_list_clients(const ForgoAuthAdminCtx *ctx,
                                  const ForgoAuthStoreListQuery *q, char *json,
                                  size_t cap) {
  enum { MAX = 256 };
  ForgoAuthStoreClient *clients = calloc(MAX, sizeof(*clients));
  if (!clients)
    return store_failed(json, cap);
  ForgoAuthStoreListResult lr = {0, 0};
  int count =
      q ? ctx->store->ops->list_clients_q(ctx->store, q, clients, MAX, &lr)
        : ctx->store->ops->list_clients(ctx->store, NULL, clients, MAX);

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_key(&w, "clients");
  forgo_json_write_arr_open(&w);
  for (int i = 0; i < count; i++) {
    const ForgoAuthStoreClient *c = &clients[i];
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "client_id", c->client_id);
    forgo_json_write_kv_bool(&w, "confidential", c->confidential);
    forgo_json_write_kv_str(&w, "redirect_uri", c->redirect_uri);
    forgo_json_write_kv_str(&w, "domain_id", c->domain_id);
    forgo_json_write_kv_str(&w, "description", c->description);
    forgo_json_write_obj_close(&w);
  }
  forgo_json_write_arr_close(&w);
  write_page(&w, q, q ? lr.total : count);
  forgo_json_write_obj_close(&w);
  free(clients);
  if (count < 0)
    return not_read(ctx, json, cap);
  return finish(&w, json, cap);
}

int forgo_auth_admin_get_client(const ForgoAuthAdminCtx *ctx,
                                const char *client_id, char *json, size_t cap) {
  static const struct {
    int bit;
    const char *name;
  } GRANTS[] = {
      {FORGO_AUTH_CONFIG_GRANT_AUTHORIZATION_CODE, "authorization_code"},
      {FORGO_AUTH_CONFIG_GRANT_CLIENT_CREDENTIALS, "client_credentials"},
      {FORGO_AUTH_CONFIG_GRANT_DEVICE_CODE, "device_code"},
      {FORGO_AUTH_CONFIG_GRANT_TOKEN_EXCHANGE, "token_exchange"},
  };
  const ForgoAuthStoreClient *c =
      ctx->store->ops->find_client(ctx->store, client_id);
  if (!c)
    return answer_error(json, cap, 404, "client_not_found");

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_str(&w, "client_id", c->client_id);
  forgo_json_write_kv_bool(&w, "confidential", c->confidential);
  forgo_json_write_kv_str(&w, "redirect_uri", c->redirect_uri);
  forgo_json_write_kv_bool(&w, "has_secret", c->has_secret);
  forgo_json_write_kv_str(&w, "domain_id", c->domain_id);
  forgo_json_write_kv_str(&w, "description", c->description);
  forgo_json_write_words(&w, "allowed_scopes", c->allowed_scopes);
  forgo_json_write_key(&w, "grant_types");
  forgo_json_write_arr_open(&w);
  for (size_t i = 0; i < sizeof(GRANTS) / sizeof(GRANTS[0]); i++)
    if (c->grant_types & GRANTS[i].bit)
      forgo_json_write_str(&w, GRANTS[i].name);
  forgo_json_write_arr_close(&w);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

/* Give the client a new secret, that is shown once. */
static int make_secret(ForgoAuthStoreClient *c, char secret[64]) {
  uint8_t raw[32];
  if (forgo_crypto_random_bytes(raw, sizeof(raw)) != 0)
    return -1;
  forgo_base64url_encode(raw, sizeof(raw), secret, 64);
  forgo_crypto_wipe(raw, sizeof(raw));
  forgo_crypto_sha256(secret, strlen(secret), c->secret_hash);
  c->has_secret = c->confidential = 1;
  return 0;
}

static int answer_client(char *json, size_t cap, int status,
                         const char *client_id, char secret[64]) {
  if (!secret[0])
    return answer_ok(json, cap, status, "client_id", client_id);
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_bool(&w, "ok", 1);
  forgo_json_write_kv_str(&w, "client_id", client_id);
  forgo_json_write_kv_str(&w, "client_secret", secret);
  forgo_json_write_kv_bool(&w, "client_secret_generated", 1);
  forgo_json_write_obj_close(&w);
  forgo_crypto_wipe(secret, 64);
  return status;
}

int forgo_auth_admin_create_client(ForgoAuthAdminCtx *ctx, const char *body,
                                   char *json, size_t cap) {
  ForgoAuthStoreClient c = {0};
  char why[256], secret[64] = "";
  int rc = forgo_auth_records_read_client(&c, body, why, sizeof(why));
  if (rc < 0)
    return answer_error(json, cap, 400, why);
  if (rc > 0 && make_secret(&c, secret) != 0)
    return answer_error(json, cap, 500, "failed to generate secret");
  if (validate_slug_format(c.client_id, 127, why, sizeof(why)) != 0) {
    snprintf(json, cap, "{\"error\":\"invalid client_id: %s\"}", why);
    return 400;
  }
  if (!c.domain_id[0])
    return answer_error(json, cap, 400, "domain_id required");
  if (!ctx->store->ops->find_domain(ctx->store, c.domain_id))
    return answer_error(json, cap, 400, "domain not found");

  rc = ctx->store->ops->put_client(ctx->store, &c);
  if (rc > 0)
    return answer_error(json, cap, 409, "client_id already exists");
  if (rc < 0)
    return store_failed(json, cap);
  return answer_client(json, cap, 201, c.client_id, secret);
}

int forgo_auth_admin_update_client(ForgoAuthAdminCtx *ctx,
                                   const char *client_id, const char *body,
                                   char *json, size_t cap) {
  for (int tries = 0; tries < MAX_TRIES; tries++) {
    const ForgoAuthStoreClient *found =
        ctx->store->ops->find_client(ctx->store, client_id);
    if (!found)
      return answer_error(json, cap, 404, "client_not_found");
    ForgoAuthStoreClient c = *found;
    char why[256], secret[64] = "";
    int rc = forgo_auth_records_read_client(&c, body, why, sizeof(why));
    int wanted = 0;
    if (forgo_json_find_flag(body, "regenerate_secret", &wanted) ==
        FORGO_JSON_WRONG_TYPE)
      return answer_error(json, cap, 400,
                          "regenerate_secret must be true or false");
    if (rc < 0 || (rc > 0 && !wanted))
      return answer_error(json, cap, 400, why);
    if (wanted && make_secret(&c, secret) != 0)
      return answer_error(json, cap, 500, "failed to generate secret");
    if (forgo_json_find(body, "domain_id") &&
        !ctx->store->ops->find_domain(ctx->store, c.domain_id))
      return answer_error(json, cap, 400, "domain not found");

    rc = ctx->store->ops->put_client(ctx->store, &c);
    if (rc < 0)
      return store_failed(json, cap);
    if (rc == 0)
      return answer_client(json, cap, 200, client_id, secret);
  }
  return too_busy(json, cap);
}

int forgo_auth_admin_delete_client(ForgoAuthAdminCtx *ctx,
                                   const char *client_id, char *json,
                                   size_t cap) {
  if (!ctx->store->ops->find_client(ctx->store, client_id))
    return answer_error(json, cap, 404, "client_not_found");
  if (ctx->store->ops->remove_client(ctx->store, client_id) != 0)
    return store_failed(json, cap);
  snprintf(json, cap, "{\"ok\":true}");
  return 200;
}

/* ========================================================================= */
/*  Domain CRUD                                                              */
/* ========================================================================= */

static int write_domain(const ForgoAuthAdminCtx *ctx, ForgoJsonWriter *w,
                        const ForgoAuthStoreDomain *d) {
  ForgoAuthStoreClient *clients = NULL;
  int max = 64, n = 64;
  while (n == max) { /* until there is room for more than there are */
    max *= 4;
    free(clients);
    clients = calloc((size_t)max, sizeof(*clients));
    n = clients ? ctx->store->ops->list_clients(ctx->store, d->domain_id,
                                                clients, max)
                : -1;
  }
  forgo_json_write_obj_open(w);
  forgo_json_write_kv_str(w, "domain_id", d->domain_id);
  forgo_json_write_kv_str(w, "display_name", d->display_name);
  forgo_json_write_kv_str(w, "description", d->description);
  forgo_json_write_kv_str(w, "audience_url", d->audience_url);
  forgo_json_write_kv_str(w, "icon_url", d->icon_url);
  forgo_json_write_kv_str(w, "default_role", d->default_role);
  forgo_json_write_kv_bool(w, "discoverable", d->discoverable);
  forgo_json_write_kv_bool(w, "members_only", d->members_only);
  forgo_json_write_key(w, "client_ids");
  forgo_json_write_arr_open(w);
  for (int i = 0; i < n; i++)
    forgo_json_write_str(w, clients[i].client_id);
  forgo_json_write_arr_close(w);
  forgo_auth_admin_json_write_links(w, d);
  forgo_json_write_kv_long(w, "created_at", (long)d->created_at);
  forgo_json_write_kv_int(w, "num_scopes", d->num_scopes);
  forgo_json_write_kv_int(w, "num_roles", d->num_roles);
  if (d->unreadable)
    forgo_json_write_kv_bool(w, "unreadable", 1);
  forgo_json_write_obj_close(w);
  free(clients);
  return n < 0 ? -1 : 0;
}

void forgo_auth_admin_json_write_links(ForgoJsonWriter *w,
                                       const ForgoAuthStoreDomain *d) {
  forgo_json_write_key(w, "links");
  forgo_json_write_arr_open(w);
  for (int i = 0; i < d->num_links; i++) {
    forgo_json_write_obj_open(w);
    forgo_json_write_kv_str(w, "label", d->links[i].label);
    forgo_json_write_kv_str(w, "url", d->links[i].url);
    forgo_json_write_obj_close(w);
  }
  forgo_json_write_arr_close(w);
}

int forgo_auth_admin_list_domains(const ForgoAuthAdminCtx *ctx,
                                  const ForgoAuthStoreListQuery *q, char *json,
                                  size_t cap) {
  enum { MAX = 256 };
  ForgoAuthStoreDomain *domains = calloc(MAX, sizeof(*domains));
  if (!domains)
    return store_failed(json, cap);
  ForgoAuthStoreListResult lr = {0, 0};
  int count =
      q ? ctx->store->ops->list_domains_q(ctx->store, q, domains, MAX, &lr)
        : ctx->store->ops->list_domains(ctx->store, domains, MAX);

  int ok = count >= 0;
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_key(&w, "domains");
  forgo_json_write_arr_open(&w);
  for (int i = 0; ok && i < count; i++)
    ok = write_domain(ctx, &w, &domains[i]) == 0;
  forgo_json_write_arr_close(&w);
  write_page(&w, q, q ? lr.total : count);
  forgo_json_write_obj_close(&w);
  free(domains);
  if (!ok)
    return not_read(ctx, json, cap);
  return finish(&w, json, cap);
}

int forgo_auth_admin_get_domain(const ForgoAuthAdminCtx *ctx,
                                const char *domain_id, char *json, size_t cap) {
  const ForgoAuthStoreDomain *d =
      ctx->store->ops->find_domain(ctx->store, domain_id);
  if (!d)
    return answer_error(json, cap, 404, "domain_not_found");
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  if (write_domain(ctx, &w, d) != 0)
    return not_read(ctx, json, cap);
  return finish(&w, json, cap);
}

int forgo_auth_admin_create_domain(ForgoAuthAdminCtx *ctx, const char *body,
                                   char *json, size_t cap) {
  ForgoAuthStoreDomain *d = calloc(1, sizeof(*d));
  if (!d)
    return store_failed(json, cap);
  char why[256], id[FORGO_AUTH_STORE_MAX_DOMAIN_ID];
  int status = 201;
  if (forgo_auth_records_read_domain(d, body, why, sizeof(why)) != 0) {
    status = answer_error(json, cap, 400, why);
  } else if (validate_slug_format(d->domain_id, 127, why, sizeof(why)) != 0) {
    snprintf(json, cap, "{\"error\":\"invalid domain_id: %s\"}", why);
    status = 400;
  } else if (!d->display_name[0]) {
    status = answer_error(json, cap, 400, "display_name required");
  } else {
    d->created_at = time(NULL);
    snprintf(id, sizeof(id), "%s", d->domain_id);
    int rc = ctx->store->ops->put_domain(ctx->store, d);
    status = rc < 0   ? store_failed(json, cap)
             : rc > 0 ? answer_error(json, cap, 409, "domain already exists")
                      : answer_ok(json, cap, 201, "domain_id", id);
  }
  free(d);
  return status;
}

/* Change a domain and save it, again if somebody else changed it meanwhile.
   change returns 0, or the status of the error it wrote. */
typedef int (*DomainChange)(ForgoAuthStoreDomain *d, const void *arg,
                            char *json, size_t cap);

static int change_domain(ForgoAuthAdminCtx *ctx, const char *domain_id,
                         DomainChange change, const void *arg, char *json,
                         size_t cap) {
  if (!domain_id || !*domain_id)
    return answer_error(json, cap, 400, "domain_id required");
  ForgoAuthStoreDomain *d = malloc(sizeof(*d));
  if (!d)
    return store_failed(json, cap);
  int status = 0, saved = 0;
  for (int tries = 0; !status && !saved && tries < MAX_TRIES; tries++) {
    const ForgoAuthStoreDomain *found =
        ctx->store->ops->find_domain(ctx->store, domain_id);
    if (!found) {
      status = answer_error(json, cap, 404, "domain_not_found");
      break;
    }
    *d = *found;
    status = change(d, arg, json, cap);
    if (status)
      break;
    int rc = ctx->store->ops->put_domain(ctx->store, d);
    if (rc < 0)
      status = store_failed(json, cap);
    saved = rc == 0;
  }
  free(d);
  return status ? status : saved ? 0 : too_busy(json, cap);
}

static int update_domain(ForgoAuthStoreDomain *d, const void *arg, char *json,
                         size_t cap) {
  char why[256];
  if (forgo_json_find(arg, "client_ids"))
    return answer_error(json, cap, 400,
                        "client_ids: change the domain_id of the client");
  if (forgo_auth_records_read_domain(d, arg, why, sizeof(why)) != 0)
    return answer_error(json, cap, 400, why);
  if (!d->display_name[0])
    return answer_error(json, cap, 400, "display_name required");
  return 0;
}

int forgo_auth_admin_update_domain(ForgoAuthAdminCtx *ctx,
                                   const char *domain_id, const char *body,
                                   char *json, size_t cap) {
  int status = change_domain(ctx, domain_id, update_domain, body, json, cap);
  if (status)
    return status;
  snprintf(json, cap, "{\"ok\":true}");
  return 200;
}

int forgo_auth_admin_delete_domain(ForgoAuthAdminCtx *ctx,
                                   const char *domain_id, char *json,
                                   size_t cap) {
  ForgoAuthStoreRemoved removed;
  /* Not looked up before: one whose rules can't be read isn't found */
  if (ctx->store->ops->remove_domain(ctx->store, domain_id, &removed) != 0)
    return ctx->store->failed
               ? store_failed(json, cap)
               : answer_error(json, cap, 404, "domain_not_found");
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_bool(&w, "ok", 1);
  forgo_json_write_kv_int(&w, "deleted_clients", removed.clients);
  forgo_json_write_kv_int(&w, "cleaned_user_roles", removed.user_roles);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

/* ========================================================================= */
/*  Scopes and roles of a domain                                             */
/* ========================================================================= */

int forgo_auth_admin_list_scopes(const ForgoAuthAdminCtx *ctx,
                                 const char *domain_id, char *json,
                                 size_t cap) {
  if (!domain_id || !*domain_id)
    return answer_error(json, cap, 400, "domain_id required");
  const ForgoAuthStoreDomain *d =
      ctx->store->ops->find_domain(ctx->store, domain_id);
  if (!d)
    return answer_error(json, cap, 404, "domain_not_found");
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_str(&w, "domain_id", d->domain_id);
  forgo_json_write_key(&w, "scopes");
  forgo_json_write_obj_open(&w);
  for (int i = 0; i < d->num_scopes; i++)
    forgo_json_write_kv_str(&w, d->scopes[i].name, d->scopes[i].description);
  forgo_json_write_obj_close(&w);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

int forgo_auth_admin_list_roles(const ForgoAuthAdminCtx *ctx,
                                const char *domain_id, char *json, size_t cap) {
  if (!domain_id || !*domain_id)
    return answer_error(json, cap, 400, "domain_id required");
  const ForgoAuthStoreDomain *d =
      ctx->store->ops->find_domain(ctx->store, domain_id);
  if (!d)
    return answer_error(json, cap, 404, "domain_not_found");
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_str(&w, "domain_id", d->domain_id);
  forgo_json_write_key(&w, "roles");
  forgo_json_write_obj_open(&w);
  for (int i = 0; i < d->num_roles; i++) {
    forgo_json_write_key(&w, d->roles[i].name);
    forgo_json_write_obj_open(&w);
    forgo_json_write_words(&w, "scopes", d->roles[i].scopes);
    forgo_json_write_obj_close(&w);
  }
  forgo_json_write_obj_close(&w);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

/* One more scope or role, or another one in place of an old one: a list with
   it alone is read like that of a whole domain. */
typedef struct {
  const char *body;
  const char *name; /* of the one to change or delete */
} RuleChange;

/* The rule in the body, alone in a domain of its own */
static ForgoAuthStoreDomain *read_rule(const char *key, const RuleChange *c,
                                       char *json, size_t cap) {
  size_t size = strlen(c->body) + 64;
  char *list = malloc(size), why[256];
  ForgoAuthStoreDomain *one = calloc(1, sizeof(*one));
  if (list && one) {
    snprintf(list, size, "{\"%s\":[%s]}", key, c->body);
    if (forgo_json_is_object(c->body) &&
        forgo_auth_store_read_rules(one, list, why, sizeof(why)) == 0) {
      free(list);
      return one;
    }
  }
  free(list);
  free(one);
  answer_error(json, cap, 400, "the name, or something else, isn't valid");
  return NULL;
}

static int add_scope(ForgoAuthStoreDomain *d, const void *arg, char *json,
                     size_t cap) {
  ForgoAuthStoreDomain *one = read_rule("scopes", arg, json, cap);
  if (!one)
    return 400;
  int status = 0;
  for (int i = 0; i < d->num_scopes; i++)
    if (strcmp(d->scopes[i].name, one->scopes[0].name) == 0)
      status = answer_error(json, cap, 409, "scope already exists");
  if (!status && d->num_scopes >= FORGO_AUTH_STORE_MAX_DOMAIN_SCOPES)
    status = answer_error(json, cap, 400, "max_scopes_reached");
  if (!status)
    d->scopes[d->num_scopes++] = one->scopes[0];
  free(one);
  return status;
}

static int delete_scope(ForgoAuthStoreDomain *d, const void *arg, char *json,
                        size_t cap) {
  const char *name = ((const RuleChange *)arg)->name;
  int i = 0;
  while (i < d->num_scopes && strcmp(d->scopes[i].name, name) != 0)
    i++;
  if (i == d->num_scopes)
    return answer_error(json, cap, 404, "scope_not_found");
  d->num_scopes--;
  memmove(&d->scopes[i], &d->scopes[i + 1],
          (size_t)(d->num_scopes - i) * sizeof(d->scopes[0]));
  /* Out of the roles that have it */
  for (int r = 0; r < d->num_roles; r++) {
    char words[sizeof(d->roles[r].scopes)], *saveptr = NULL;
    memcpy(words, d->roles[r].scopes, sizeof(words));
    d->roles[r].scopes[0] = '\0';
    for (char *tok = strtok_r(words, " ", &saveptr); tok;
         tok = strtok_r(NULL, " ", &saveptr))
      if (strcmp(tok, name) != 0)
        forgo_auth_util_add_word(d->roles[r].scopes, sizeof(words), tok);
  }
  return 0;
}

static int add_role(ForgoAuthStoreDomain *d, const void *arg, char *json,
                    size_t cap) {
  ForgoAuthStoreDomain *one = read_rule("roles", arg, json, cap);
  if (!one)
    return 400;
  int status = 0;
  if (forgo_auth_store_find_role(d, one->roles[0].name))
    status = answer_error(json, cap, 409, "role already exists");
  else if (d->num_roles >= FORGO_AUTH_STORE_MAX_DOMAIN_ROLES)
    status = answer_error(json, cap, 400, "max_roles_reached");
  else
    d->roles[d->num_roles++] = one->roles[0];
  free(one);
  return status;
}

static int find_role(const ForgoAuthStoreDomain *d, const char *name) {
  const ForgoAuthStoreRole *r = forgo_auth_store_find_role(d, name);
  return r ? (int)(r - d->roles) : -1;
}

static int update_role(ForgoAuthStoreDomain *d, const void *arg, char *json,
                       size_t cap) {
  const RuleChange *c = arg;
  int i = find_role(d, c->name);
  if (i < 0)
    return answer_error(json, cap, 404, "role_not_found");
  if (!forgo_json_find(c->body, "scopes"))
    return 0;
  /* A role with the scopes of the body */
  size_t size = strlen(c->body) + 64;
  char *all = malloc(size);
  ForgoAuthStoreDomain *one = calloc(1, sizeof(*one));
  int ok = all && one && forgo_json_is_object(c->body);
  if (ok) {
    snprintf(all, size, "{\"roles\":{\"role\":%s}}", c->body);
    char why[256];
    ok = forgo_auth_store_read_rules(one, all, why, sizeof(why)) == 0;
  }
  if (ok)
    memcpy(d->roles[i].scopes, one->roles[0].scopes,
           sizeof(d->roles[i].scopes));
  free(all);
  free(one);
  return ok ? 0
            : answer_error(json, cap, 400, "scopes: not a list, or too long");
}

static int delete_role(ForgoAuthStoreDomain *d, const void *arg, char *json,
                       size_t cap) {
  const char *name = ((const RuleChange *)arg)->name;
  int i = find_role(d, name);
  if (i < 0)
    return answer_error(json, cap, 404, "role_not_found");
  /* A domain without any restricts nobody: that has to be asked for */
  if (d->num_roles == 1 && d->num_scopes > 0)
    return answer_error(json, cap, 409,
                        "without its last role, the domain would give all "
                        "scopes to every user: add another role first");
  if (strcmp(d->default_role, name) == 0)
    d->default_role[0] = '\0';
  d->num_roles--;
  memmove(&d->roles[i], &d->roles[i + 1],
          (size_t)(d->num_roles - i) * sizeof(d->roles[0]));
  return 0;
}

static int create_rule(ForgoAuthAdminCtx *ctx, const char *body,
                       DomainChange change, char *json, size_t cap) {
  char domain_id[FORGO_AUTH_STORE_MAX_DOMAIN_ID];
  char name[FORGO_AUTH_STORE_MAX_ROLE];
  if (read_text(body, "domain_id", domain_id, sizeof(domain_id), json, cap) ||
      read_text(body, "name", name, sizeof(name), json, cap))
    return 400;
  if (!name[0])
    return answer_error(json, cap, 400, "name required");
  const RuleChange c = {.body = body};
  int status = change_domain(ctx, domain_id, change, &c, json, cap);
  return status ? status : answer_ok(json, cap, 201, "name", name);
}

int forgo_auth_admin_create_scope(ForgoAuthAdminCtx *ctx, const char *body,
                                  char *json, size_t cap) {
  return create_rule(ctx, body, add_scope, json, cap);
}

int forgo_auth_admin_create_role(ForgoAuthAdminCtx *ctx, const char *body,
                                 char *json, size_t cap) {
  return create_rule(ctx, body, add_role, json, cap);
}

int forgo_auth_admin_delete_scope(ForgoAuthAdminCtx *ctx, const char *domain_id,
                                  const char *name, char *json, size_t cap) {
  const RuleChange c = {.name = name};
  int status = change_domain(ctx, domain_id, delete_scope, &c, json, cap);
  return status ? status : answer_ok(json, cap, 200, "name", name);
}

int forgo_auth_admin_update_role(ForgoAuthAdminCtx *ctx, const char *domain_id,
                                 const char *name, const char *body, char *json,
                                 size_t cap) {
  const RuleChange c = {.body = body, .name = name};
  int status = change_domain(ctx, domain_id, update_role, &c, json, cap);
  return status ? status : answer_ok(json, cap, 200, "name", name);
}

int forgo_auth_admin_delete_role(ForgoAuthAdminCtx *ctx, const char *domain_id,
                                 const char *name, char *json, size_t cap) {
  const RuleChange c = {.name = name};
  int status = change_domain(ctx, domain_id, delete_role, &c, json, cap);
  return status ? status : answer_ok(json, cap, 200, "name", name);
}

/* ========================================================================= */
/*  Config Reload                                                            */
/* ========================================================================= */

int forgo_auth_admin_reload_config(ForgoAuthAdminCtx *ctx, char *json,
                                   size_t cap) {
  if (!ctx->config->config_path[0])
    return answer_error(json, cap, 400, "no config file loaded");

  ForgoAuthConfig new_cfg;
  forgo_auth_config_defaults(&new_cfg);
  if (forgo_auth_config_load_file(&new_cfg, ctx->config->config_path) != 0)
    return answer_error(json, cap, 400,
                        "the config file can't be used: the server's log says "
                        "why. Nothing was changed");
  /* The keys are for the start, and not to be kept */
  int rc = forgo_auth_config_apply_env(&new_cfg);
  forgo_crypto_wipe(new_cfg.encryption_key, sizeof(new_cfg.encryption_key));
  forgo_crypto_wipe(new_cfg.old_encryption_key,
                    sizeof(new_cfg.old_encryption_key));

  /* What was settled at the start stays, wherever it came from */
  const ForgoAuthConfig *old = ctx->config;
  memcpy(new_cfg.config_path, old->config_path, sizeof(old->config_path));
  memcpy(new_cfg.issuer, old->issuer, sizeof(old->issuer));
  memcpy(new_cfg.store_uri, old->store_uri, sizeof(old->store_uri));
  memcpy(new_cfg.privkey_path, old->privkey_path, sizeof(old->privkey_path));
  memcpy(new_cfg.keyring_path, old->keyring_path, sizeof(old->keyring_path));
  memcpy(new_cfg.bind, old->bind, sizeof(old->bind));
  new_cfg.port = old->port;
  new_cfg.dev = old->dev;
  new_cfg.secure_cookies = old->secure_cookies;
  if (new_cfg.dev && !new_cfg.admin_token[0])
    snprintf(new_cfg.admin_token, sizeof(new_cfg.admin_token), "%s",
             FORGO_AUTH_DEV_ADMIN_TOKEN);
  if (rc != 0 || forgo_auth_config_validate(&new_cfg) != 0) {
    forgo_auth_config_drop_file(&new_cfg);
    return answer_error(json, cap, 400,
                        "the new config can't be used: the server's log says "
                        "why. Nothing was changed");
  }

  ForgoAuthRecordsImport done;
  char why[400];
  rc = forgo_auth_records_import(
      ctx->store, new_cfg.file,
      !forgo_auth_config_issuer_is_loopback(old->issuer), &done, why,
      sizeof(why));
  forgo_auth_config_drop_file(&new_cfg);
  if (rc != 0) {
    fprintf(stderr, "forgo: config file: %s\n", why);
    return answer_error(json, cap, 400, why);
  }
  *ctx->config = new_cfg;

  snprintf(json, cap,
           "{\"ok\":true,\"clients\":%d,\"domains\":%d,\"saved\":%d,"
           "\"removed\":%d}",
           done.clients, done.domains, done.saved, done.removed);
  return 200;
}

/* ========================================================================= */
/*  Health Checks                                                            */
/* ========================================================================= */

int forgo_auth_admin_health(char *json, size_t cap) {
  snprintf(json, cap, "{\"status\":\"ok\"}");
  return 200;
}

int forgo_auth_admin_ready(const ForgoAuthAdminCtx *ctx, char *json,
                           size_t cap) {
  char value[FORGO_AUTH_STORE_MAX_SETTING];
  if (!ctx->store || ctx->store->ops->get_setting(ctx->store, "encryption_key",
                                                  value, sizeof(value)) < 0) {
    snprintf(json, cap, "{\"status\":\"not_ready\",\"reason\":\"no store\"}");
    return 503;
  }
  snprintf(json, cap, "{\"status\":\"ready\"}");
  return 200;
}

/* ========================================================================= */
/*  User Role Management                                                     */
/* ========================================================================= */

int forgo_auth_admin_list_user_roles(const ForgoAuthAdminCtx *ctx,
                                     const char *user_id, char *json,
                                     size_t cap) {
  ForgoAuthStoreUserRole roles[64];
  int count =
      ctx->store->ops->list_user_roles(ctx->store, user_id, NULL, roles, 64);
  if (count < 0)
    return not_read(ctx, json, cap);

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_key(&w, "roles");
  forgo_json_write_arr_open(&w);
  for (int i = 0; i < count; i++) {
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "domain_id", roles[i].domain_id);
    forgo_json_write_kv_str(&w, "role_name", roles[i].role_name);
    forgo_json_write_kv_long(&w, "assigned_at", (long)roles[i].assigned_at);
    forgo_json_write_obj_close(&w);
  }
  forgo_json_write_arr_close(&w);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

int forgo_auth_admin_add_user_role(ForgoAuthAdminCtx *ctx, const char *user_id,
                                   const char *body, char *json, size_t cap) {
  char role[FORGO_AUTH_STORE_MAX_ROLE];
  char domain_id[FORGO_AUTH_STORE_MAX_DOMAIN_ID];
  if (read_text(body, "role", role, sizeof(role), json, cap) ||
      read_text(body, "domain_id", domain_id, sizeof(domain_id), json, cap))
    return 400;
  if (!role[0])
    return answer_error(json, cap, 400, "role required");
  if (!domain_id[0])
    return answer_error(json, cap, 400, "domain_id required");
  if (!ctx->store->ops->find_user(ctx->store, user_id))
    return answer_error(json, cap, 404, "user_not_found");
  const ForgoAuthStoreDomain *d =
      ctx->store->ops->find_domain(ctx->store, domain_id);
  if (!d)
    return answer_error(json, cap, 404, "domain_not_found");
  if (!forgo_auth_store_find_role(d, role))
    return answer_error(json, cap, 404, "role_not_found");

  int rc = ctx->store->ops->add_user_role(ctx->store, user_id, domain_id, role);
  if (rc != 0)
    return rc > 0 ? answer_error(json, cap, 409, "role already assigned")
                  : store_failed(json, cap);
  /* If it was deleted meanwhile, the user must not have it when it comes back */
  d = ctx->store->ops->find_domain(ctx->store, domain_id);
  if (!d || !forgo_auth_store_find_role(d, role)) {
    ctx->store->ops->remove_user_role(ctx->store, user_id, domain_id, role);
    return ctx->store->failed ? store_failed(json, cap)
                              : answer_error(json, cap, 404, "role_not_found");
  }
  snprintf(json, cap, "{\"ok\":true}");
  return 201;
}

/* domain_id may be "", for a role of an older version */
int forgo_auth_admin_remove_user_role(ForgoAuthAdminCtx *ctx,
                                      const char *user_id,
                                      const char *domain_id, const char *role,
                                      char *json, size_t cap) {
  if (!domain_id)
    return answer_error(json, cap, 400, "domain_id required");
  if (ctx->store->ops->remove_user_role(ctx->store, user_id, domain_id, role) !=
      0)
    return answer_error(json, cap, 404, "role_not_found");
  snprintf(json, cap, "{\"ok\":true}");
  return 200;
}

/* ========================================================================= */
/*  User CRUD                                                                */
/* ========================================================================= */

int forgo_auth_admin_list_users(const ForgoAuthAdminCtx *ctx,
                                const ForgoAuthStoreListQuery *q, char *json,
                                size_t cap) {
  ForgoAuthStoreUser users[256];
  ForgoAuthStoreListResult lr = {0, 0};
  int count;

  if (q && ctx->store->ops->list_users_q) {
    count = ctx->store->ops->list_users_q(ctx->store, q, users, 256, &lr);
  } else {
    count = ctx->store->ops->list_users(ctx->store, users, 256);
    lr.count = count;
    lr.total = count;
  }

  if (count < 0)
    return not_read(ctx, json, cap);
  int offset = q ? q->offset : 0;
  int limit = q ? (q->limit > 0 ? q->limit : 50) : 50;

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_key(&w, "users");
  forgo_json_write_arr_open(&w);

  for (int i = 0; i < count; i++) {
    /* Hide the system @admin user from API consumers */
    if (strcmp(users[i].username, "admin") == 0)
      continue;
    forgo_auth_admin_json_write_user(&w, &users[i]);
  }
  forgo_json_write_arr_close(&w);
  forgo_json_write_kv_int(&w, "total", lr.total);
  forgo_json_write_kv_int(&w, "offset", offset);
  forgo_json_write_kv_int(&w, "limit", limit);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

int forgo_auth_admin_get_user(const ForgoAuthAdminCtx *ctx, const char *user_id,
                              char *json, size_t cap) {
  const ForgoAuthStoreUser *u = ctx->store->ops->find_user(ctx->store, user_id);
  if (!u) {
    snprintf(json, cap, "{\"error\":\"user_not_found\"}");
    return 404;
  }
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  /* json_write_user writes { ... } — we reopen to add expires_at */
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_str(&w, "user_id", u->user_id);
  forgo_json_write_kv_str(&w, "username", u->username);
  forgo_json_write_kv_str(&w, "display_name", u->display_name);
  forgo_json_write_kv_int(&w, "status", u->status);
  forgo_json_write_kv_str(&w, "status_name",
                          forgo_auth_admin_user_status_name(u->status));
  forgo_json_write_kv_bool(&w, "email_verified", u->email_verified);
  forgo_json_write_kv_bool(&w, "has_email", u->has_email);
  forgo_json_write_kv_bool(&w, "has_totp", u->totp_secret_enc_len > 0 ? 1 : 0);
  forgo_json_write_kv_long(&w, "created_at", (long)u->created_at);
  forgo_json_write_kv_long(&w, "expires_at", (long)u->expires_at);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

/* The status, and whether the address is verified, if a request has them. Taken
   for something else, "disabled" would leave a user in. Returns 0, or -1 with
   the answer in json. */
static int read_user_numbers(const char *body, int *status, int *verified,
                             char *json, size_t cap) {
  if (forgo_json_find_int(body, "status", status) == FORGO_JSON_WRONG_TYPE ||
      *status < -1 || *status > FORGO_AUTH_STORE_USER_SETUP_REQUIRED ||
      (*status == -1 && forgo_json_find(body, "status"))) {
    answer_error(json, cap, 400, "invalid_status: a number from 0 to 4");
    return -1;
  }
  /* true or false, as it is listed, or 1 or 0 */
  if (forgo_json_find_flag(body, "email_verified", verified) ==
          FORGO_JSON_WRONG_TYPE &&
      (forgo_json_find_int(body, "email_verified", verified) != 0 ||
       *verified < 0 || *verified > 1)) {
    answer_error(json, cap, 400, "invalid_email_verified: true or false");
    return -1;
  }
  return 0;
}

int forgo_auth_admin_create_user(ForgoAuthAdminCtx *ctx, const char *body,
                                 char *json, size_t cap) {
  char username[64], reason[128];
  char display_name[FORGO_AUTH_STORE_MAX_DISPLAY_NAME];
  int status = FORGO_AUTH_STORE_USER_ACTIVE;

  char email[256], totp_hex[132];
  if (read_text(body, "username", username, sizeof(username), json, cap) ||
      read_text(body, "display_name", display_name, sizeof(display_name), json,
                cap) ||
      read_text(body, "email", email, sizeof(email), json, cap) ||
      read_text(body, "totp_secret", totp_hex, sizeof(totp_hex), json, cap))
    return 400;
  int email_verified = -1;
  if (read_user_numbers(body, &status, &email_verified, json, cap) != 0)
    return 400;

  if (!username[0]) {
    snprintf(json, cap, "{\"error\":\"username required\"}");
    return 400;
  }
  if (forgo_auth_util_validate_username(username, reason, sizeof(reason)) !=
      0) {
    snprintf(json, cap, "{\"error\":\"invalid username: %s\"}", reason);
    return 400;
  }
  if (!display_name[0]) {
    snprintf(json, cap, "{\"error\":\"display_name required\"}");
    return 400;
  }
  if (!forgo_auth_util_is_plain_text(display_name)) {
    snprintf(json, cap, "{\"error\":\"invalid_display_name\"}");
    return 400;
  }

  /* Check username availability */
  if (ctx->store->ops->find_user_by_username(ctx->store, username)) {
    snprintf(json, cap, "{\"error\":\"username_taken\"}");
    return 409;
  }

  ForgoAuthStoreUser u = {0};

  /* Generate user_id */
  uint8_t id_bytes[8];
  forgo_crypto_random_bytes(id_bytes, 8);
  char id_hex[17];
  for (int i = 0; i < 8; i++) {
    id_hex[i * 2] = "0123456789abcdef"[id_bytes[i] >> 4];
    id_hex[i * 2 + 1] = "0123456789abcdef"[id_bytes[i] & 0x0F];
  }
  id_hex[16] = '\0';
  snprintf(u.user_id, sizeof(u.user_id), "usr_%s", id_hex);

  snprintf(u.username, sizeof(u.username), "%s", username);
  snprintf(u.display_name, sizeof(u.display_name), "%s", display_name);
  u.status = status;
  u.created_at = time(NULL);

  /* Optional: email */
  if (email[0] && forgo_auth_vault_set_email(ctx->vault, &u, email) != 0) {
    snprintf(json, cap, "{\"error\":\"invalid_email\"}");
    return 400;
  }

  /* Optional: admin can skip verification */
  u.email_verified = email_verified > 0;

  /* Optional: set TOTP secret (hex-encoded, e.g. 40 hex chars = 20 bytes) */
  if (totp_hex[0]) {
    uint8_t secret[64] = {0};
    size_t len = strlen(totp_hex) / 2;
    int ok = strlen(totp_hex) % 2 == 0 && len >= 16 && len <= sizeof(secret) &&
             strspn(totp_hex, "0123456789abcdefABCDEF") == 2 * len;
    for (size_t i = 0; ok && i < len; i++) {
      unsigned int byte;
      sscanf(totp_hex + i * 2, "%2x", &byte);
      secret[i] = (uint8_t)byte;
    }
    ok = ok && forgo_auth_vault_set_totp(ctx->vault, &u, secret, len) == 0;
    forgo_crypto_wipe(secret, sizeof(secret));
    if (!ok) {
      snprintf(json, cap, "{\"error\":\"invalid_totp_secret\"}");
      return 400;
    }
  }
  if (u.has_email && u.email_verified &&
      ctx->store->ops->find_user_by_email_hash(ctx->store, u.email_hash)) {
    snprintf(json, cap, "{\"error\":\"email_taken\"}");
    return 409;
  }

  if (ctx->store->ops->add_user(ctx->store, &u) != 0) {
    snprintf(json, cap, "{\"error\":\"user not saved\"}");
    return 500;
  }

  json_ok_with(json, cap, "user_id", u.user_id);
  return 201;
}

int forgo_auth_admin_end_logins(ForgoAuthAdminCtx *ctx, const char *user_id) {
  int a = ctx->store->ops->revoke_user_sessions_for_user(ctx->store, user_id);
  int b = ctx->store->ops->revoke_sessions_for_user(ctx->store, user_id);
  return a < 0 || b < 0 ? -1 : 0;
}

int forgo_auth_admin_update_user(ForgoAuthAdminCtx *ctx, const char *user_id,
                                 const char *body, char *json, size_t cap) {
  const ForgoAuthStoreUser *found =
      ctx->store->ops->find_user(ctx->store, user_id);
  if (!found) {
    snprintf(json, cap, "{\"error\":\"user_not_found\"}");
    return 404;
  }
  ForgoAuthStoreUser u = *found;

  /* All of the request is checked first. Then each part is saved by itself,
     so nothing another request changes meanwhile is undone. */
  char display_name[FORGO_AUTH_STORE_MAX_DISPLAY_NAME] = "";
  int status = -1;

  char new_username[64], new_email[256];
  if (read_text(body, "display_name", display_name, sizeof(display_name), json,
                cap) ||
      read_text(body, "username", new_username, sizeof(new_username), json,
                cap) ||
      read_text(body, "email", new_email, sizeof(new_email), json, cap))
    return 400;
  if (display_name[0]) {
    if (!forgo_auth_util_is_plain_text(display_name)) {
      snprintf(json, cap, "{\"error\":\"invalid_display_name\"}");
      return 400;
    }
  }
  int email_verified = -1;
  if (read_user_numbers(body, &status, &email_verified, json, cap) != 0)
    return 400;

  /* Optional: username change */
  int rename = 0;
  if (new_username[0] && strcmp(new_username, u.username) != 0) {
    char check_json[512];
    forgo_auth_admin_check_username(ctx, new_username, check_json,
                                    sizeof(check_json));
    char status_str[32];
    forgo_json_find_string(check_json, "status", status_str,
                           sizeof(status_str));
    if (strcmp(status_str, "available") != 0) {
      snprintf(json, cap, "{\"error\":\"username_unavailable\"}");
      return 409;
    }
    rename = 1;
  }

  /* Optional: email change */
  int new_address = 0;
  if (new_email[0]) {
    if (forgo_auth_vault_set_email(ctx->vault, &u, new_email) != 0) {
      snprintf(json, cap, "{\"error\":\"invalid_email\"}");
      return 400;
    }
    /* Check uniqueness (exclude self) */
    const ForgoAuthStoreUser *dup =
        ctx->store->ops->find_user_by_email_hash(ctx->store, u.email_hash);
    if (dup && strcmp(dup->user_id, user_id) != 0) {
      snprintf(json, cap, "{\"error\":\"email_taken\"}");
      return 409;
    }
    /* A new address isn't verified unless the request says so */
    u.email_verified = email_verified > 0;
    new_address = 1;
  } else if (email_verified > 0 && u.has_email) {
    const ForgoAuthStoreUser *owner =
        ctx->store->ops->find_user_by_email_hash(ctx->store, u.email_hash);
    if (owner && strcmp(owner->user_id, user_id) != 0)
      return answer_error(json, cap, 409, "email_taken");
  }

  const ForgoAuthStoreOps *ops = ctx->store->ops;
  if ((status >= 0 && ops->set_user_status(ctx->store, user_id, -1, status)) ||
      (status == FORGO_AUTH_STORE_USER_DISABLED &&
       forgo_auth_admin_end_logins(ctx, user_id)) ||
      (display_name[0] &&
       ops->set_user_display_name(ctx->store, user_id, display_name)) ||
      (rename && ops->set_user_username(ctx->store, user_id, new_username)) ||
      (new_address && ops->set_user_email(ctx->store, &u)) ||
      (!new_address && email_verified >= 0 &&
       ops->set_email_verified(ctx->store, user_id, NULL,
                               email_verified > 0))) {
    snprintf(json, cap, "{\"error\":\"user not saved\"}");
    return 500;
  }

  snprintf(json, cap, "{\"ok\":true}");
  return 200;
}

int forgo_auth_admin_delete_user(ForgoAuthAdminCtx *ctx, const char *user_id,
                                 char *json, size_t cap) {
  /* Prevent deletion of the system @admin user */
  const ForgoAuthStoreUser *u = ctx->store->ops->find_user(ctx->store, user_id);
  if (u && strcmp(u->username, "admin") == 0) {
    snprintf(json, cap, "{\"error\":\"cannot_delete_admin\"}");
    return 403;
  }

  if (!u) {
    snprintf(json, cap, "{\"error\":\"user_not_found\"}");
    return 404;
  }
  /* Their sessions, tokens and roles go with them */
  if (ctx->store->ops->remove_user(ctx->store, user_id) != 0) {
    snprintf(json, cap, "{\"error\":\"user not deleted\"}");
    return 500;
  }
  snprintf(json, cap, "{\"ok\":true}");
  return 200;
}

int forgo_auth_admin_approve_user(ForgoAuthAdminCtx *ctx, const char *user_id,
                                  char *json, size_t cap) {
  const ForgoAuthStoreUser *found =
      ctx->store->ops->find_user(ctx->store, user_id);
  if (!found) {
    snprintf(json, cap, "{\"error\":\"user_not_found\"}");
    return 404;
  }
  ForgoAuthStoreUser u = *found;
  if (u.status != FORGO_AUTH_STORE_USER_PENDING) {
    snprintf(json, cap, "{\"error\":\"user is not pending\"}");
    return 400;
  }
  /* State machine: PENDING → EMAIL_UNVERIFIED (if has email) or ACTIVE */
  if (u.has_email && !u.email_verified) {
    u.status = FORGO_AUTH_STORE_USER_EMAIL_UNVERIFIED;
  } else {
    u.status = FORGO_AUTH_STORE_USER_ACTIVE;
  }
  if (ctx->store->ops->set_user_status(
          ctx->store, user_id, FORGO_AUTH_STORE_USER_PENDING, u.status) != 0) {
    snprintf(json, cap, "{\"error\":\"user is not pending\"}");
    return 409;
  }
  snprintf(json, cap, "{\"ok\":true,\"new_status\":%d}", u.status);
  return 200;
}

/* ========================================================================= */
/*  User Session Management                                                  */
/* ========================================================================= */

int forgo_auth_admin_list_user_sessions(const ForgoAuthAdminCtx *ctx,
                                        const char *user_id, char *json,
                                        size_t cap) {
  ForgoAuthStoreUserSession sessions[256];
  int count =
      ctx->store->ops->list_user_sessions(ctx->store, user_id, sessions, 256);
  if (count < 0)
    return not_read(ctx, json, cap);

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_key(&w, "sessions");
  forgo_json_write_arr_open(&w);
  for (int i = 0; i < count; i++) {
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "session_id", sessions[i].session_id);
    forgo_json_write_kv_str(&w, "auth_method", sessions[i].auth_method);
    forgo_json_write_kv_str(&w, "ip", sessions[i].ip);
    forgo_json_write_kv_str(&w, "user_agent", sessions[i].user_agent);
    forgo_json_write_kv_long(&w, "created_at", (long)sessions[i].created_at);
    forgo_json_write_kv_long(&w, "expires_at", (long)sessions[i].expires_at);
    forgo_json_write_obj_close(&w);
  }
  forgo_json_write_arr_close(&w);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

int forgo_auth_admin_list_all_sessions(const ForgoAuthAdminCtx *ctx,
                                       const ForgoAuthStoreListQuery *q,
                                       char *json, size_t cap) {
  ForgoAuthStoreUserSession sessions[256];
  ForgoAuthStoreListResult lr = {0, 0};
  int count;

  if (q && ctx->store->ops->list_user_sessions_q) {
    count = ctx->store->ops->list_user_sessions_q(ctx->store, q, sessions, 256,
                                                  &lr);
  } else {
    /* Fallback: no paginated query available */
    count = 0;
    lr.count = 0;
    lr.total = 0;
  }

  if (count < 0)
    return not_read(ctx, json, cap);
  int offset = q ? q->offset : 0;
  int limit = q ? (q->limit > 0 ? q->limit : 50) : 50;

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_key(&w, "sessions");
  forgo_json_write_arr_open(&w);
  for (int i = 0; i < count; i++) {
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "session_id", sessions[i].session_id);
    forgo_json_write_kv_str(&w, "user_id", sessions[i].user_id);
    /* Look up username */
    const ForgoAuthStoreUser *u =
        ctx->store->ops->find_user(ctx->store, sessions[i].user_id);
    forgo_json_write_kv_str(&w, "username", u ? u->username : "");
    forgo_json_write_kv_str(&w, "auth_method", sessions[i].auth_method);
    forgo_json_write_kv_str(&w, "ip", sessions[i].ip);
    forgo_json_write_kv_str(&w, "user_agent", sessions[i].user_agent);
    forgo_json_write_kv_long(&w, "created_at", (long)sessions[i].created_at);
    forgo_json_write_kv_long(&w, "expires_at", (long)sessions[i].expires_at);
    forgo_json_write_obj_close(&w);
  }
  forgo_json_write_arr_close(&w);
  forgo_json_write_kv_int(&w, "total", lr.total);
  forgo_json_write_kv_int(&w, "offset", offset);
  forgo_json_write_kv_int(&w, "limit", limit);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

int forgo_auth_admin_revoke_user_sessions(ForgoAuthAdminCtx *ctx,
                                          const char *user_id, char *json,
                                          size_t cap) {
  int count =
      ctx->store->ops->revoke_user_sessions_for_user(ctx->store, user_id);
  int tokens = ctx->store->ops->revoke_sessions_for_user(ctx->store, user_id);
  if (count < 0 || tokens < 0) {
    snprintf(json, cap, "{\"error\":\"sessions not revoked\"}");
    return 500;
  }
  snprintf(json, cap, "{\"ok\":true,\"revoked\":%d,\"revoked_tokens\":%d}",
           count, tokens);
  return 200;
}

/* ========================================================================= */
/*  Invite CRUD                                                              */
/* ========================================================================= */

int forgo_auth_admin_list_invites(const ForgoAuthAdminCtx *ctx,
                                  const ForgoAuthStoreListQuery *q, char *json,
                                  size_t cap) {
  ForgoAuthStoreInvite invites[256];
  ForgoAuthStoreListResult lr = {0, 0};
  int count;

  if (q && ctx->store->ops->list_invites_q) {
    count = ctx->store->ops->list_invites_q(ctx->store, q, invites, 256, &lr);
  } else {
    count = ctx->store->ops->list_invites(ctx->store, invites, 256);
    lr.count = count;
    lr.total = count;
  }

  if (count < 0)
    return not_read(ctx, json, cap);
  int offset = q ? q->offset : 0;
  int limit = q ? (q->limit > 0 ? q->limit : 50) : 50;

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_key(&w, "invites");
  forgo_json_write_arr_open(&w);
  for (int i = 0; i < count; i++) {
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "code", invites[i].code);
    forgo_json_write_kv_str(&w, "reserved_username",
                            invites[i].reserved_username);
    forgo_json_write_kv_str(&w, "created_by", invites[i].created_by);
    forgo_json_write_kv_long(&w, "expires_at", (long)invites[i].expires_at);
    forgo_json_write_kv_int(&w, "used", invites[i].used);
    forgo_json_write_obj_close(&w);
  }
  forgo_json_write_arr_close(&w);
  forgo_json_write_kv_int(&w, "total", lr.total);
  forgo_json_write_kv_int(&w, "offset", offset);
  forgo_json_write_kv_int(&w, "limit", limit);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

int forgo_auth_admin_create_invite(ForgoAuthAdminCtx *ctx, const char *body,
                                   char *json, size_t cap) {
  ForgoAuthStoreInvite inv = {0};
  char *name = inv.reserved_username, why[128];
  if (read_text(body, "reserved_username", name, sizeof(inv.reserved_username),
                json, cap) ||
      read_text(body, "created_by", inv.created_by, sizeof(inv.created_by),
                json, cap))
    return 400;
  /* Taken for something it isn't: whoever has the link can use an invite */
  if (forgo_json_find(body, "email"))
    return answer_error(json, cap, 400,
                        "email: an invite isn't bound to an address");
  if (!inv.created_by[0])
    snprintf(inv.created_by, sizeof(inv.created_by), "admin");
  int ttl = (int)ctx->config->invite_ttl;
  if (forgo_json_find_int(body, "ttl", &ttl) == FORGO_JSON_WRONG_TYPE ||
      forgo_json_find(body, "expires_in"))
    return answer_error(json, cap, 400, "ttl must be a number of seconds");
  if (ttl < 60)
    ttl = 60; /* minimum 1 minute */
  if (ttl > 2592000)
    ttl = 2592000; /* maximum 30 days */
  inv.expires_at = time(NULL) + ttl;

  if (name[0]) {
    if (forgo_auth_util_validate_username(name, why, sizeof(why)) != 0)
      return answer_error(json, cap, 400, why);
    if (ctx->store->ops->find_user_by_username(ctx->store, name))
      return answer_error(json, cap, 409, "username_taken");
    if (ctx->store->ops->find_blocked_username(ctx->store, name))
      return answer_error(json, cap, 409, "username_blocked");
  }

  uint8_t bytes[16];
  if (forgo_crypto_random_bytes(bytes, sizeof(bytes)) != 0)
    return answer_error(json, cap, 500, "invite not saved");
  for (int i = 0; i < 16; i++)
    snprintf(inv.code + 2 * i, 3, "%02x", bytes[i]);

  /* With the reservation */
  int rc = ctx->store->ops->add_invite(ctx->store, &inv);
  if (rc != 0)
    return rc > 0 ? answer_error(json, cap, 409,
                                 "another invite is for this username")
                  : answer_error(json, cap, 500, "invite not saved");
  json_ok_with(json, cap, "code", inv.code);
  return 201;
}

int forgo_auth_admin_delete_invite(ForgoAuthAdminCtx *ctx, const char *code,
                                   char *json, size_t cap) {
  const ForgoAuthStoreInvite *inv =
      ctx->store->ops->find_invite(ctx->store, code);
  if (!inv)
    return answer_error(json, cap, 404, "invite_not_found");

  /* The name that is free then, for the answer */
  char released[FORGO_AUTH_STORE_MAX_USERNAME] = "";
  const ForgoAuthStoreReservedUsername *r =
      inv->reserved_username[0] && !inv->used
          ? ctx->store->ops->find_reserved_username(ctx->store,
                                                    inv->reserved_username)
          : NULL;
  if (r && strcmp(r->invite_code, code) == 0 &&
      strcmp(r->reason, FORGO_AUTH_STORE_FOR_INVITE) == 0)
    snprintf(released, sizeof(released), "%s", r->username);

  if (ctx->store->ops->remove_invite(ctx->store, code) != 0)
    return answer_error(json, cap, 500, "invite not deleted");
  if (released[0])
    json_ok_with(json, cap, "released_username", released);
  else
    snprintf(json, cap, "{\"ok\":true}");
  return 200;
}

/* ========================================================================= */
/*  Username Governance                                                      */
/* ========================================================================= */

int forgo_auth_admin_list_reserved_usernames(const ForgoAuthAdminCtx *ctx,
                                             const ForgoAuthStoreListQuery *q,
                                             char *json, size_t cap) {
  ForgoAuthStoreReservedUsername names[256];
  ForgoAuthStoreListResult lr = {0, 0};
  int count;

  if (q && ctx->store->ops->list_reserved_usernames_q) {
    count = ctx->store->ops->list_reserved_usernames_q(ctx->store, q, names,
                                                       256, &lr);
  } else {
    count = ctx->store->ops->list_reserved_usernames(ctx->store, names, 256);
    lr.count = count;
    lr.total = count;
  }

  if (count < 0)
    return not_read(ctx, json, cap);
  int offset = q ? q->offset : 0;
  int limit = q ? (q->limit > 0 ? q->limit : 50) : 50;

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_key(&w, "reserved");
  forgo_json_write_arr_open(&w);
  for (int i = 0; i < count; i++) {
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "username", names[i].username);
    forgo_json_write_kv_str(&w, "reason", names[i].reason);
    if (names[i].invite_code[0])
      forgo_json_write_kv_str(&w, "invite_code", names[i].invite_code);
    forgo_json_write_obj_close(&w);
  }
  forgo_json_write_arr_close(&w);
  forgo_json_write_kv_int(&w, "total", lr.total);
  forgo_json_write_kv_int(&w, "offset", offset);
  forgo_json_write_kv_int(&w, "limit", limit);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

int forgo_auth_admin_add_reserved_username(ForgoAuthAdminCtx *ctx,
                                           const char *body, char *json,
                                           size_t cap) {
  char username[FORGO_AUTH_STORE_MAX_USERNAME];
  char reason[FORGO_AUTH_STORE_MAX_REASON];
  if (read_text(body, "username", username, sizeof(username), json, cap) ||
      read_text(body, "reason", reason, sizeof(reason), json, cap))
    return 400;

  if (!username[0]) {
    snprintf(json, cap, "{\"error\":\"username required\"}");
    return 400;
  }
  char vreason[128];
  if (forgo_auth_util_validate_username(username, vreason, sizeof(vreason)) !=
      0) {
    snprintf(json, cap, "{\"error\":\"%s\"}", vreason);
    return 400;
  }

  ForgoAuthStoreReservedUsername r;
  memset(&r, 0, sizeof(r));
  snprintf(r.username, sizeof(r.username), "%s", username);
  snprintf(r.reason, sizeof(r.reason), "%s", reason[0] ? reason : "reserved");
  r.created_at = time(NULL);

  if (ctx->store->ops->add_reserved_username(ctx->store, &r) != 0) {
    return ctx->store->failed
               ? store_failed(json, cap)
               : answer_error(json, cap, 409, "already reserved");
  }

  snprintf(json, cap, "{\"ok\":true}");
  return 201;
}

/* The unused invite that a username is reserved for, or "" */
static void invite_for(ForgoAuthAdminCtx *ctx, const char *username,
                       char code[FORGO_AUTH_STORE_MAX_INVITE_CODE]) {
  const ForgoAuthStoreReservedUsername *r =
      ctx->store->ops->find_reserved_username(ctx->store, username);
  snprintf(code, FORGO_AUTH_STORE_MAX_INVITE_CODE, "%s",
           r ? r->invite_code : "");
  const ForgoAuthStoreInvite *inv =
      code[0] ? ctx->store->ops->find_invite(ctx->store, code) : NULL;
  if (!inv || inv->used)
    code[0] = '\0';
}

int forgo_auth_admin_remove_reserved_username(ForgoAuthAdminCtx *ctx,
                                              const char *username, char *json,
                                              size_t cap) {
  /* The invite is then for any name: the store does both */
  char code[FORGO_AUTH_STORE_MAX_INVITE_CODE];
  invite_for(ctx, username, code);
  if (ctx->store->ops->remove_reserved_username(ctx->store, username) != 0)
    return ctx->store->failed ? store_failed(json, cap)
                              : answer_error(json, cap, 404, "not_found");
  if (code[0])
    json_ok_with(json, cap, "cleared_invite", code);
  else
    snprintf(json, cap, "{\"ok\":true}");
  return 200;
}

int forgo_auth_admin_list_blocked_usernames(const ForgoAuthAdminCtx *ctx,
                                            const ForgoAuthStoreListQuery *q,
                                            char *json, size_t cap) {
  ForgoAuthStoreBlockedUsername names[256];
  ForgoAuthStoreListResult lr = {0, 0};
  int count;

  if (q && ctx->store->ops->list_blocked_usernames_q) {
    count = ctx->store->ops->list_blocked_usernames_q(ctx->store, q, names, 256,
                                                      &lr);
  } else {
    count = ctx->store->ops->list_blocked_usernames(ctx->store, names, 256);
    lr.count = count;
    lr.total = count;
  }

  if (count < 0)
    return not_read(ctx, json, cap);
  int offset = q ? q->offset : 0;
  int limit = q ? (q->limit > 0 ? q->limit : 50) : 50;

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_key(&w, "blocked");
  forgo_json_write_arr_open(&w);
  for (int i = 0; i < count; i++) {
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "username", names[i].username);
    forgo_json_write_kv_str(&w, "reason", names[i].reason);
    forgo_json_write_obj_close(&w);
  }
  forgo_json_write_arr_close(&w);
  forgo_json_write_kv_int(&w, "total", lr.total);
  forgo_json_write_kv_int(&w, "offset", offset);
  forgo_json_write_kv_int(&w, "limit", limit);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

int forgo_auth_admin_add_blocked_username(ForgoAuthAdminCtx *ctx,
                                          const char *body, char *json,
                                          size_t cap) {
  char username[FORGO_AUTH_STORE_MAX_USERNAME];
  char reason[FORGO_AUTH_STORE_MAX_REASON];
  if (read_text(body, "username", username, sizeof(username), json, cap) ||
      read_text(body, "reason", reason, sizeof(reason), json, cap))
    return 400;

  if (!username[0]) {
    snprintf(json, cap, "{\"error\":\"username required\"}");
    return 400;
  }
  char vreason[128];
  if (forgo_auth_util_validate_username(username, vreason, sizeof(vreason)) !=
      0) {
    snprintf(json, cap, "{\"error\":\"%s\"}", vreason);
    return 400;
  }

  ForgoAuthStoreBlockedUsername b;
  memset(&b, 0, sizeof(b));
  snprintf(b.username, sizeof(b.username), "%s", username);
  snprintf(b.reason, sizeof(b.reason), "%s", reason[0] ? reason : "blocked");
  b.created_at = time(NULL);

  if (ctx->store->ops->add_blocked_username(ctx->store, &b) != 0) {
    return ctx->store->failed ? store_failed(json, cap)
                              : answer_error(json, cap, 409, "already blocked");
  }

  snprintf(json, cap, "{\"ok\":true}");
  return 201;
}

int forgo_auth_admin_remove_blocked_username(ForgoAuthAdminCtx *ctx,
                                             const char *username, char *json,
                                             size_t cap) {
  if (ctx->store->ops->remove_blocked_username(ctx->store, username) != 0) {
    snprintf(json, cap, "{\"error\":\"not_found\"}");
    return 404;
  }
  snprintf(json, cap, "{\"ok\":true}");
  return 200;
}

/* ========================================================================= */
/*  Batch Username Operations                                                */
/* ========================================================================= */

#define BATCH_MAX 100

/* Each name is saved by itself. If some weren't, that is what is said. */
static int answer_part(char *json, size_t cap, int done, int count) {
  char text[96];
  snprintf(text, sizeof(text), "only %d of %d were changed: try again", done,
           count);
  return answer_error(json, cap, 409, text);
}

int forgo_auth_admin_batch_add_reserved(ForgoAuthAdminCtx *ctx,
                                        const char *body, char *json,
                                        size_t cap) {
  const char *arr = forgo_json_find(body, "items");
  if (!arr || *arr != '[') {
    snprintf(json, cap, "{\"error\":\"items array required\"}");
    return 400;
  }

  /* First pass: parse and validate all items */
  char usernames[BATCH_MAX][FORGO_AUTH_STORE_MAX_USERNAME];
  char reasons[BATCH_MAX][FORGO_AUTH_STORE_MAX_REASON];
  int count = 0;

  const char *p = arr + 1;
  p = forgo_json_skip_ws(p);
  while (*p && *p != ']') {
    if (count >= BATCH_MAX) {
      snprintf(json, cap, "{\"error\":\"batch size exceeds maximum of %d\"}",
               BATCH_MAX);
      return 400;
    }
    if (read_text(p, "username", usernames[count], sizeof(usernames[count]),
                  json, cap) ||
        read_text(p, "reason", reasons[count], sizeof(reasons[count]), json,
                  cap))
      return 400;
    if (!usernames[count][0]) {
      snprintf(json, cap, "{\"error\":\"username required in item %d\"}",
               count);
      return 400;
    }
    {
      char vreason[128];
      if (forgo_auth_util_validate_username(usernames[count], vreason,
                                            sizeof(vreason)) != 0) {
        snprintf(json, cap, "{\"error\":\"%s (item %d: %s)\"}", vreason, count,
                 usernames[count]);
        return 400;
      }
    }
    count++;
    p = forgo_json_skip(p);
    p = forgo_json_skip_ws(p);
    if (*p == ',') {
      p++;
      p = forgo_json_skip_ws(p);
    }
  }

  if (count == 0) {
    snprintf(json, cap, "{\"error\":\"items array is empty\"}");
    return 400;
  }

  /* Validate: check for conflicts */
  ForgoJsonWriter w;
  int errors = 0;
  char err_buf[FORGO_AUTH_ADMIN_MAX_JSON];
  ForgoJsonWriter ew;
  forgo_json_writer_init(&ew, err_buf, sizeof(err_buf));
  forgo_json_write_arr_open(&ew);

  for (int i = 0; i < count; i++) {
    if (ctx->store->ops->find_reserved_username(ctx->store, usernames[i])) {
      forgo_json_write_obj_open(&ew);
      forgo_json_write_kv_str(&ew, "username", usernames[i]);
      forgo_json_write_kv_str(&ew, "error", "already reserved");
      forgo_json_write_obj_close(&ew);
      errors++;
    } else if (ctx->store->ops->find_blocked_username(ctx->store,
                                                      usernames[i])) {
      forgo_json_write_obj_open(&ew);
      forgo_json_write_kv_str(&ew, "username", usernames[i]);
      forgo_json_write_kv_str(&ew, "error", "username is blocked");
      forgo_json_write_obj_close(&ew);
      errors++;
    } else if (ctx->store->ops->find_user_by_username(ctx->store,
                                                      usernames[i])) {
      forgo_json_write_obj_open(&ew);
      forgo_json_write_kv_str(&ew, "username", usernames[i]);
      forgo_json_write_kv_str(&ew, "error", "taken by user");
      forgo_json_write_obj_close(&ew);
      errors++;
    }
  }

  forgo_json_write_arr_close(&ew);

  if (errors) {
    forgo_json_writer_init(&w, json, cap);
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "error", "validation_failed");
    forgo_json_write_key(&w, "details");
    forgo_json_write_raw(&w, err_buf);
    forgo_json_write_obj_close(&w);
    return 400;
  }

  /* Second pass: add all */
  int done = 0;
  for (int i = 0; i < count; i++) {
    ForgoAuthStoreReservedUsername r;
    memset(&r, 0, sizeof(r));
    snprintf(r.username, sizeof(r.username), "%s", usernames[i]);
    snprintf(r.reason, sizeof(r.reason), "%s",
             reasons[i][0] ? reasons[i] : "reserved");
    r.created_at = time(NULL);
    done += ctx->store->ops->add_reserved_username(ctx->store, &r) == 0;
  }
  if (done < count)
    return answer_part(json, cap, done, count);

  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_bool(&w, "ok", 1);
  forgo_json_write_kv_int(&w, "count", count);
  forgo_json_write_obj_close(&w);
  return 201;
}

int forgo_auth_admin_batch_remove_reserved(ForgoAuthAdminCtx *ctx,
                                           const char *body, char *json,
                                           size_t cap) {
  const char *arr = forgo_json_find(body, "usernames");
  if (!arr || *arr != '[') {
    snprintf(json, cap, "{\"error\":\"usernames array required\"}");
    return 400;
  }

  /* First pass: parse all usernames */
  char usernames[BATCH_MAX][FORGO_AUTH_STORE_MAX_USERNAME];
  int count = 0;

  const char *p = arr + 1;
  p = forgo_json_skip_ws(p);
  while (*p && *p != ']') {
    if (count >= BATCH_MAX) {
      snprintf(json, cap, "{\"error\":\"batch size exceeds maximum of %d\"}",
               BATCH_MAX);
      return 400;
    }
    if (*p == '"') {
      if (forgo_json_text(p, usernames[count], sizeof(usernames[count])) != 0)
        return answer_error(json, cap, 400, "a username is too long");
      p = forgo_json_skip(p);
      count++;
    } else {
      return answer_error(json, cap, 400, "usernames must be texts");
    }
    p = forgo_json_skip_ws(p);
    if (*p == ',') {
      p++;
      p = forgo_json_skip_ws(p);
    }
  }

  if (count == 0) {
    snprintf(json, cap, "{\"error\":\"usernames array is empty\"}");
    return 400;
  }

  /* Validate: all must exist */
  ForgoJsonWriter w;
  int errors = 0;
  char err_buf[FORGO_AUTH_ADMIN_MAX_JSON];
  ForgoJsonWriter ew;
  forgo_json_writer_init(&ew, err_buf, sizeof(err_buf));
  forgo_json_write_arr_open(&ew);

  for (int i = 0; i < count; i++) {
    if (!ctx->store->ops->find_reserved_username(ctx->store, usernames[i])) {
      forgo_json_write_obj_open(&ew);
      forgo_json_write_kv_str(&ew, "username", usernames[i]);
      forgo_json_write_kv_str(&ew, "error", "not_found");
      forgo_json_write_obj_close(&ew);
      errors++;
    }
  }

  forgo_json_write_arr_close(&ew);

  if (errors) {
    forgo_json_writer_init(&w, json, cap);
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "error", "not_found");
    forgo_json_write_key(&w, "details");
    forgo_json_write_raw(&w, err_buf);
    forgo_json_write_obj_close(&w);
    return 404;
  }

  /* Second pass: remove all, tracking cleared invites */
  int cleared_invites = 0, done = 0;
  for (int i = 0; i < count; i++) {
    char code[FORGO_AUTH_STORE_MAX_INVITE_CODE];
    invite_for(ctx, usernames[i], code);
    if (ctx->store->ops->remove_reserved_username(ctx->store, usernames[i]) ==
        0) {
      done++;
      cleared_invites += code[0] != '\0';
    }
  }
  if (done < count)
    return answer_part(json, cap, done, count);

  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_bool(&w, "ok", 1);
  forgo_json_write_kv_int(&w, "count", count);
  forgo_json_write_kv_int(&w, "cleared_invites", cleared_invites);
  forgo_json_write_obj_close(&w);
  return 200;
}

int forgo_auth_admin_batch_add_blocked(ForgoAuthAdminCtx *ctx, const char *body,
                                       char *json, size_t cap) {
  const char *arr = forgo_json_find(body, "items");
  if (!arr || *arr != '[') {
    snprintf(json, cap, "{\"error\":\"items array required\"}");
    return 400;
  }

  /* First pass: parse and validate all items */
  char usernames[BATCH_MAX][FORGO_AUTH_STORE_MAX_USERNAME];
  char reasons[BATCH_MAX][FORGO_AUTH_STORE_MAX_REASON];
  int count = 0;

  const char *p = arr + 1;
  p = forgo_json_skip_ws(p);
  while (*p && *p != ']') {
    if (count >= BATCH_MAX) {
      snprintf(json, cap, "{\"error\":\"batch size exceeds maximum of %d\"}",
               BATCH_MAX);
      return 400;
    }
    if (read_text(p, "username", usernames[count], sizeof(usernames[count]),
                  json, cap) ||
        read_text(p, "reason", reasons[count], sizeof(reasons[count]), json,
                  cap))
      return 400;
    if (!usernames[count][0]) {
      snprintf(json, cap, "{\"error\":\"username required in item %d\"}",
               count);
      return 400;
    }
    {
      char vreason[128];
      if (forgo_auth_util_validate_username(usernames[count], vreason,
                                            sizeof(vreason)) != 0) {
        snprintf(json, cap, "{\"error\":\"%s (item %d: %s)\"}", vreason, count,
                 usernames[count]);
        return 400;
      }
    }
    count++;
    p = forgo_json_skip(p);
    p = forgo_json_skip_ws(p);
    if (*p == ',') {
      p++;
      p = forgo_json_skip_ws(p);
    }
  }

  if (count == 0) {
    snprintf(json, cap, "{\"error\":\"items array is empty\"}");
    return 400;
  }

  /* Validate: check for conflicts */
  ForgoJsonWriter w;
  int errors = 0;
  char err_buf[FORGO_AUTH_ADMIN_MAX_JSON];
  ForgoJsonWriter ew;
  forgo_json_writer_init(&ew, err_buf, sizeof(err_buf));
  forgo_json_write_arr_open(&ew);

  for (int i = 0; i < count; i++) {
    if (ctx->store->ops->find_blocked_username(ctx->store, usernames[i])) {
      forgo_json_write_obj_open(&ew);
      forgo_json_write_kv_str(&ew, "username", usernames[i]);
      forgo_json_write_kv_str(&ew, "error", "already blocked");
      forgo_json_write_obj_close(&ew);
      errors++;
    } else if (ctx->store->ops->find_reserved_username(ctx->store,
                                                       usernames[i])) {
      forgo_json_write_obj_open(&ew);
      forgo_json_write_kv_str(&ew, "username", usernames[i]);
      forgo_json_write_kv_str(&ew, "error", "username is reserved");
      forgo_json_write_obj_close(&ew);
      errors++;
    } else if (ctx->store->ops->find_user_by_username(ctx->store,
                                                      usernames[i])) {
      forgo_json_write_obj_open(&ew);
      forgo_json_write_kv_str(&ew, "username", usernames[i]);
      forgo_json_write_kv_str(&ew, "error", "taken by user");
      forgo_json_write_obj_close(&ew);
      errors++;
    }
  }

  forgo_json_write_arr_close(&ew);

  if (errors) {
    forgo_json_writer_init(&w, json, cap);
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "error", "validation_failed");
    forgo_json_write_key(&w, "details");
    forgo_json_write_raw(&w, err_buf);
    forgo_json_write_obj_close(&w);
    return 400;
  }

  /* Second pass: add all */
  int done = 0;
  for (int i = 0; i < count; i++) {
    ForgoAuthStoreBlockedUsername b;
    memset(&b, 0, sizeof(b));
    snprintf(b.username, sizeof(b.username), "%s", usernames[i]);
    snprintf(b.reason, sizeof(b.reason), "%s",
             reasons[i][0] ? reasons[i] : "blocked");
    b.created_at = time(NULL);
    done += ctx->store->ops->add_blocked_username(ctx->store, &b) == 0;
  }
  if (done < count)
    return answer_part(json, cap, done, count);

  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_bool(&w, "ok", 1);
  forgo_json_write_kv_int(&w, "count", count);
  forgo_json_write_obj_close(&w);
  return 201;
}

int forgo_auth_admin_batch_remove_blocked(ForgoAuthAdminCtx *ctx,
                                          const char *body, char *json,
                                          size_t cap) {
  const char *arr = forgo_json_find(body, "usernames");
  if (!arr || *arr != '[') {
    snprintf(json, cap, "{\"error\":\"usernames array required\"}");
    return 400;
  }

  /* First pass: parse all usernames */
  char usernames[BATCH_MAX][FORGO_AUTH_STORE_MAX_USERNAME];
  int count = 0;

  const char *p = arr + 1;
  p = forgo_json_skip_ws(p);
  while (*p && *p != ']') {
    if (count >= BATCH_MAX) {
      snprintf(json, cap, "{\"error\":\"batch size exceeds maximum of %d\"}",
               BATCH_MAX);
      return 400;
    }
    if (*p == '"') {
      if (forgo_json_text(p, usernames[count], sizeof(usernames[count])) != 0)
        return answer_error(json, cap, 400, "a username is too long");
      p = forgo_json_skip(p);
      count++;
    } else {
      return answer_error(json, cap, 400, "usernames must be texts");
    }
    p = forgo_json_skip_ws(p);
    if (*p == ',') {
      p++;
      p = forgo_json_skip_ws(p);
    }
  }

  if (count == 0) {
    snprintf(json, cap, "{\"error\":\"usernames array is empty\"}");
    return 400;
  }

  /* Validate: all must exist */
  ForgoJsonWriter w;
  int errors = 0;
  char err_buf[FORGO_AUTH_ADMIN_MAX_JSON];
  ForgoJsonWriter ew;
  forgo_json_writer_init(&ew, err_buf, sizeof(err_buf));
  forgo_json_write_arr_open(&ew);

  for (int i = 0; i < count; i++) {
    if (!ctx->store->ops->find_blocked_username(ctx->store, usernames[i])) {
      forgo_json_write_obj_open(&ew);
      forgo_json_write_kv_str(&ew, "username", usernames[i]);
      forgo_json_write_kv_str(&ew, "error", "not_found");
      forgo_json_write_obj_close(&ew);
      errors++;
    }
  }

  forgo_json_write_arr_close(&ew);

  if (errors) {
    forgo_json_writer_init(&w, json, cap);
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "error", "not_found");
    forgo_json_write_key(&w, "details");
    forgo_json_write_raw(&w, err_buf);
    forgo_json_write_obj_close(&w);
    return 404;
  }

  /* Second pass: remove all */
  int done = 0;
  for (int i = 0; i < count; i++)
    done +=
        ctx->store->ops->remove_blocked_username(ctx->store, usernames[i]) == 0;
  if (done < count)
    return answer_part(json, cap, done, count);

  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_bool(&w, "ok", 1);
  forgo_json_write_kv_int(&w, "count", count);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

/* ========================================================================= */
/*  Username Availability                                                    */
/* ========================================================================= */

int forgo_auth_admin_check_username(const ForgoAuthAdminCtx *ctx,
                                    const char *username, char *json,
                                    size_t cap) {
  if (!username || !*username) {
    snprintf(json, cap, "{\"error\":\"username required\"}");
    return 400;
  }

  char reason[128];
  if (forgo_auth_util_validate_username(username, reason, sizeof(reason)) !=
      0) {
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, json, cap);
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "username", username);
    forgo_json_write_kv_str(&w, "status", "invalid");
    forgo_json_write_kv_str(&w, "reason", reason);
    forgo_json_write_obj_close(&w);
    return 200;
  }

  const char *status_str = "available";
  if (ctx->store->ops->find_user_by_username(ctx->store, username))
    status_str = "unavailable";
  else if (ctx->store->ops->find_reserved_username(ctx->store, username))
    status_str = "unavailable";
  else if (ctx->store->ops->find_blocked_username(ctx->store, username))
    status_str = "not_allowed";

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_str(&w, "username", username);
  forgo_json_write_kv_str(&w, "status", status_str);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

/* ========================================================================= */
/*  Audit Log                                                                */
/* ========================================================================= */

void forgo_auth_admin_audit_log(ForgoAuthAdminCtx *ctx, const char *event,
                                const char *actor_id, const char *actor_type,
                                const char *target_id, const char *ip,
                                const char *detail, int severity) {
  if (!ctx->store->ops->add_audit_event)
    return;
  ForgoAuthStoreAuditEvent e = {0};
  snprintf(e.event, sizeof(e.event), "%s", event ? event : "");
  snprintf(e.actor_id, sizeof(e.actor_id), "%s", actor_id ? actor_id : "");
  snprintf(e.actor_type, sizeof(e.actor_type), "%s",
           actor_type ? actor_type : "system");
  snprintf(e.target_id, sizeof(e.target_id), "%s", target_id ? target_id : "");
  snprintf(e.ip, sizeof(e.ip), "%s", ip ? ip : "");
  snprintf(e.detail, sizeof(e.detail), "%s", detail ? detail : "");
  e.severity = severity;
  /* Some of it is whatever a client sent, and maybe cut in a character */
  char *const texts[] = {e.actor_id, e.target_id, e.ip, e.detail};
  for (size_t i = 0; i < sizeof(texts) / sizeof(texts[0]); i++)
    forgo_auth_util_clean_text(texts[i]);
  /* What it is about has happened. To answer that it failed would be wrong, and
     what is answered may not come again: a token, or recovery codes. */
  int failed = ctx->store->failed;
  if (ctx->store->ops->add_audit_event(ctx->store, &e) != 0)
    fprintf(stderr,
            "forgo-auth: audit event %s was not saved (actor %s, target %s)\n",
            e.event, e.actor_id, e.target_id);
  ctx->store->failed = failed;
}

int forgo_auth_admin_list_logs(const ForgoAuthAdminCtx *ctx,
                               const char *type_filter, time_t since, int limit,
                               char *json, size_t cap) {
  if (!ctx->store->ops->list_audit_events) {
    snprintf(json, cap, "{\"events\":[]}");
    return 200;
  }

  if (limit <= 0 || limit > 500)
    limit = 100;

  ForgoAuthStoreAuditFilter f = {
      .event_prefix = type_filter,
      .since = since,
      .severity = -1,
  };

  ForgoAuthStoreAuditEvent events[500];
  int count = ctx->store->ops->list_audit_events(ctx->store, &f, events, limit);
  if (count < 0)
    return not_read(ctx, json, cap);

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_key(&w, "events");
  forgo_json_write_arr_open(&w);
  for (int i = 0; i < count; i++)
    forgo_auth_admin_json_write_audit_event(&w, &events[i]);
  forgo_json_write_arr_close(&w);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

int forgo_auth_admin_list_logs_q(const ForgoAuthAdminCtx *ctx,
                                 const ForgoAuthStoreListQuery *q,
                                 const char *type_filter, time_t since,
                                 char *json, size_t cap) {
  ForgoAuthStoreAuditFilter f = {
      .event_prefix = type_filter,
      .since = since,
      .severity = -1,
  };

  int limit = q->limit > 0 ? q->limit : 50;
  if (limit > 500)
    limit = 500;

  ForgoAuthStoreAuditEvent events[500];
  ForgoAuthStoreListResult result = {0, 0};
  int count = ctx->store->ops->list_audit_events_q(ctx->store, q, &f, events,
                                                   limit, &result);
  if (count < 0)
    return not_read(ctx, json, cap);

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_key(&w, "events");
  forgo_json_write_arr_open(&w);
  for (int i = 0; i < count; i++)
    forgo_auth_admin_json_write_audit_event(&w, &events[i]);
  forgo_json_write_arr_close(&w);
  forgo_json_write_kv_int(&w, "total", result.total);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}

int forgo_auth_admin_log_stats(const ForgoAuthAdminCtx *ctx, char *json,
                               size_t cap) {
  time_t now = time(NULL);
  time_t day_ago = now - 86400;

  int logins_24h = 0, login_failures_24h = 0, tokens_24h = 0, admin_24h = 0;
  if (ctx->store->ops->count_audit_events) {
    logins_24h = ctx->store->ops->count_audit_events(
        ctx->store, "user.login.success", day_ago);
    login_failures_24h = ctx->store->ops->count_audit_events(
        ctx->store, "user.login.failed", day_ago);
    tokens_24h = ctx->store->ops->count_audit_events(
        ctx->store, "oauth.token.granted", day_ago);
    admin_24h =
        ctx->store->ops->count_audit_events(ctx->store, "admin.", day_ago);
  }

  /* Pages of nothing, for their totals */
  const ForgoAuthStoreOps *ops = ctx->store->ops;
  const ForgoAuthStoreListQuery q = {.status_filter = -1};
  ForgoAuthStoreListResult users = {0, 0}, clients = {0, 0}, invites = {0, 0},
                           domains = {0, 0}, sessions = {0, 0};
  ops->list_users_q(ctx->store, &q, NULL, 0, &users);
  ops->list_clients_q(ctx->store, &q, NULL, 0, &clients);
  ops->list_invites_q(ctx->store, &q, NULL, 0, &invites);
  ops->list_domains_q(ctx->store, &q, NULL, 0, &domains);
  ops->list_user_sessions_q(ctx->store, &q, NULL, 0, &sessions);

  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_int(&w, "logins_24h", logins_24h);
  forgo_json_write_kv_int(&w, "login_failures_24h", login_failures_24h);
  forgo_json_write_kv_int(&w, "tokens_granted_24h", tokens_24h);
  forgo_json_write_kv_int(&w, "admin_actions_24h", admin_24h);
  forgo_json_write_kv_int(&w, "users", users.total);
  forgo_json_write_kv_int(&w, "clients", clients.total);
  forgo_json_write_kv_int(&w, "domains", domains.total);
  forgo_json_write_kv_int(&w, "invites", invites.total);
  forgo_json_write_kv_int(&w, "sessions", sessions.total);
  forgo_json_write_obj_close(&w);
  return finish(&w, json, cap);
}
