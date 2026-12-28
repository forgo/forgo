/*
    forgo_auth_store_sql.c
    ----------------------
    Clients, domains, roles, logins and settings, in SQL that SQLite and
    PostgreSQL both take.
*/

#if defined(FORGO_SQLITE) || defined(FORGO_POSTGRES)

#include "forgo_auth_store_sql.h"
#include "forgo_auth_store_rules.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define COPY(field, value) snprintf(field, sizeof(field), "%s", value)

static int run(ForgoAuthStore *st, const char *sql, int n,
               const char *const *params, SqlRow row, void *arg) {
  return ((SqlStore *)st)->run(st, sql, n, params, row, arg);
}

/* Run a statement for all rows with one value: how many it changed, or -1. */
static int run_one(ForgoAuthStore *st, const char *sql, const char *value) {
  return run(st, sql, 1, &value, NULL, NULL);
}

static int lock(ForgoAuthStore *st, SqlLock what, const char *id, int shared) {
  SqlStore *ss = (SqlStore *)st;
  return ss->lock ? ss->lock(st, what, id, shared) : 0;
}

/* End a transaction. Returns ok if it was saved, else -1. */
static int finish(ForgoAuthStore *st, int ok) {
  SqlStore *ss = (SqlStore *)st;
  if (ok >= 0 && ss->commit(st) == 0)
    return ok;
  ss->rollback(st);
  return -1;
}

/* Rows go to an array */
typedef struct {
  void *out;
  int max, count;
} Rows;

/* 0 if a version was saved, 1 if there is another one, -1 on failure. */
static int put_result(int changed) {
  return changed < 0 ? -1 : changed == 0;
}

/* ---- Clients ---- */

#define CLIENT_COLUMNS                                                         \
  "client_id, %s, has_secret, redirect_uri, confidential, grant_types,"        \
  " allowed_scopes, domain_id, description, version"

static void client_row(void *arg, const char *const *cols) {
  Rows *rows = arg;
  if (rows->count >= rows->max)
    return;
  ForgoAuthStoreClient *c = (ForgoAuthStoreClient *)rows->out + rows->count++;
  memset(c, 0, sizeof(*c));
  COPY(c->client_id, cols[0]);
  for (int i = 0; i < 32 && strlen(cols[1]) == 64; i++) {
    char hex[3] = {cols[1][2 * i], cols[1][2 * i + 1], 0};
    c->secret_hash[i] = (uint8_t)strtoul(hex, NULL, 16);
  }
  c->has_secret = atoi(cols[2]);
  COPY(c->redirect_uri, cols[3]);
  c->confidential = atoi(cols[4]);
  c->grant_types = atoi(cols[5]);
  COPY(c->allowed_scopes, cols[6]);
  COPY(c->domain_id, cols[7]);
  COPY(c->description, cols[8]);
  c->version = atoi(cols[9]);
  c->occupied = 1;
}

static int select_clients(ForgoAuthStore *st, const char *rest, int n,
                          const char *const *params, ForgoAuthStoreClient *out,
                          int max) {
  char sql[3000];
  snprintf(sql, sizeof(sql), "SELECT " CLIENT_COLUMNS " FROM clients %s",
           ((SqlStore *)st)->hash_to_hex, rest);
  Rows rows = {.out = out, .max = max};
  return run(st, sql, n, params, client_row, &rows) < 0 ? -1 : rows.count;
}

const ForgoAuthStoreClient *sql_find_client(ForgoAuthStore *st,
                                            const char *id) {
  ForgoAuthStoreClient *found = &((SqlStore *)st)->found_client;
  return select_clients(st, "WHERE client_id=$1", 1, &id, found, 1) == 1 ? found
                                                                         : NULL;
}

int sql_put_client(ForgoAuthStore *st, const ForgoAuthStoreClient *c) {
  char hash[65], has_secret[12], confidential[12], grant_types[12], version[12];
  for (int i = 0; i < 32; i++)
    snprintf(hash + 2 * i, 3, "%02x", c->secret_hash[i]);
  snprintf(has_secret, sizeof(has_secret), "%d", c->has_secret);
  snprintf(confidential, sizeof(confidential), "%d", c->confidential);
  snprintf(grant_types, sizeof(grant_types), "%d", c->grant_types);
  snprintf(version, sizeof(version), "%d", c->version);
  const char *params[] = {hash,         has_secret,     c->redirect_uri,
                          confidential, grant_types,    c->allowed_scopes,
                          c->domain_id, c->description, c->client_id,
                          version};
  char sql[1024];
  if (c->version == 0)
    snprintf(sql, sizeof(sql),
             "INSERT INTO clients (secret_hash, has_secret, redirect_uri,"
             " confidential, grant_types, allowed_scopes, domain_id,"
             " description, client_id, version)"
             " VALUES (%s, $2, $3, $4, $5, $6, $7, $8, $9, 1)"
             " ON CONFLICT DO NOTHING",
             ((SqlStore *)st)->hex_to_hash);
  else
    snprintf(sql, sizeof(sql),
             "UPDATE clients SET secret_hash=%s, has_secret=$2,"
             " redirect_uri=$3, confidential=$4, grant_types=$5,"
             " allowed_scopes=$6, domain_id=$7, description=$8,"
             " version=version+1 WHERE client_id=$9 AND version=$10",
             ((SqlStore *)st)->hex_to_hash);
  return put_result(run(st, sql, c->version == 0 ? 9 : 10, params, NULL, NULL));
}

/* Begin what changes many codes and sessions at once: one at a time, as two of
   them could each wait for a row that the other has. */
static int begin_ending(ForgoAuthStore *st) {
  if (((SqlStore *)st)->begin(st) != 0)
    return -1;
  if (lock(st, SQL_LOCK_ENDING, "", 0) == 0)
    return 0;
  ((SqlStore *)st)->rollback(st);
  return -1;
}

int sql_remove_client(ForgoAuthStore *st, const char *id) {
  if (begin_ending(st) != 0)
    return -1;
  int ok = lock(st, SQL_LOCK_CLIENT, id, 0) == 0 &&
           run_one(st, "DELETE FROM clients WHERE client_id=$1", id) == 1 &&
           run_one(st, "DELETE FROM sessions WHERE client_id=$1", id) >= 0 &&
           run_one(st, "DELETE FROM auth_codes WHERE client_id=$1", id) >= 0 &&
           run_one(st, "DELETE FROM device_codes WHERE client_id=$1", id) >= 0;
  return finish(st, ok ? 0 : -1);
}

int sql_list_clients(ForgoAuthStore *st, const char *domain_id,
                     ForgoAuthStoreClient *out, int max) {
  char rest[96];
  snprintf(rest, sizeof(rest), "%s ORDER BY client_id LIMIT %d",
           domain_id ? "WHERE domain_id=$1" : "", max);
  return select_clients(st, rest, domain_id ? 1 : 0, &domain_id, out, max);
}

/* ---- Pages of a list ---- */

static void number_row(void *arg, const char *const *cols) {
  *(int *)arg = atoi(cols[0]);
}

/* The rest of a query for one page of what matches the search, in order.
   Counts all that match. */
static int page(ForgoAuthStore *st, const char *table, const SqlFilter *f,
                const char *order, const char *key,
                const ForgoAuthStoreListQuery *q, int max, char *rest,
                size_t cap, int *total) {
  char sql[2400];
  const char *dir = q->sort_dir == FORGO_AUTH_STORE_SORT_DESC ? "DESC" : "ASC";
  *total = 0;
  snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM %s %s", table, f->where);
  if (f->failed || run(st, sql, f->n, f->params, number_row, total) < 0)
    return -1;
  snprintf(rest, cap, "%s ORDER BY %s %s, %s %s LIMIT %d OFFSET %d", f->where,
           order, dir, key, dir,
           q->limit > 0 && q->limit < max ? q->limit : max,
           q->offset > 0 ? q->offset : 0);
  return 0;
}

static int sorted_by(const ForgoAuthStoreListQuery *q, const char *column) {
  return q->sort_col && strcmp(q->sort_col, column) == 0;
}

int sql_list_clients_q(ForgoAuthStore *st, const ForgoAuthStoreListQuery *q,
                       ForgoAuthStoreClient *out, int max,
                       ForgoAuthStoreListResult *result) {
  char rest[2400];
  SqlFilter f = {0};
  *result = (ForgoAuthStoreListResult){0, 0};
  sql_filter_search(&f, q->search, "client_id", "description", NULL);
  int rc = page(st, "clients", &f,
                sorted_by(q, "confidential") ? "confidential" : "client_id",
                "client_id", q, max, rest, sizeof(rest), &result->total);
  int count = rc < 0 ? -1 : select_clients(st, rest, f.n, f.params, out, max);
  result->count = count < 0 ? 0 : count;
  return count;
}

/* ---- Domains ---- */

#define DOMAIN_COLUMNS                                                         \
  "domain_id, display_name, description, audience_url, icon_url,"              \
  " default_role, discoverable, created_at, rules, version"

static void domain_row(void *arg, const char *const *cols) {
  Rows *rows = arg;
  if (rows->count >= rows->max)
    return;
  ForgoAuthStoreDomain *d = (ForgoAuthStoreDomain *)rows->out + rows->count++;
  memset(d, 0, sizeof(*d));
  COPY(d->domain_id, cols[0]);
  COPY(d->display_name, cols[1]);
  COPY(d->description, cols[2]);
  COPY(d->audience_url, cols[3]);
  COPY(d->icon_url, cols[4]);
  COPY(d->default_role, cols[5]);
  d->discoverable = atoi(cols[6]);
  d->created_at = (time_t)atoll(cols[7]);
  d->version = atoi(cols[9]);
  d->occupied = 1;
  /* Without its rules it would be a domain that restricts nobody */
  char why[128];
  if (cols[8][0] &&
      forgo_auth_store_read_rules(d, cols[8], why, sizeof(why)) != 0) {
    fprintf(stderr, "forgo: the rules of domain %s can't be read: %s\n",
            d->domain_id, why);
    d->num_scopes = d->num_roles = d->num_links = 0;
    d->unreadable = 1;
  }
}

static int select_domains(ForgoAuthStore *st, const char *rest, int n,
                          const char *const *params, ForgoAuthStoreDomain *out,
                          int max) {
  char sql[3000];
  snprintf(sql, sizeof(sql), "SELECT " DOMAIN_COLUMNS " FROM domains %s", rest);
  Rows rows = {.out = out, .max = max};
  return run(st, sql, n, params, domain_row, &rows) < 0 ? -1 : rows.count;
}

const ForgoAuthStoreDomain *sql_find_domain(ForgoAuthStore *st,
                                            const char *id) {
  ForgoAuthStoreDomain *found = &((SqlStore *)st)->found_domain;
  return select_domains(st, "WHERE domain_id=$1", 1, &id, found, 1) == 1 &&
                 !found->unreadable
             ? found
             : NULL;
}

static int save_domain(ForgoAuthStore *st, const ForgoAuthStoreDomain *d) {
  char *rules = forgo_auth_store_rules_json(d);
  if (!rules)
    return -1;
  char discoverable[12], created_at[24], version[12];
  snprintf(discoverable, sizeof(discoverable), "%d", d->discoverable);
  snprintf(created_at, sizeof(created_at), "%lld", (long long)d->created_at);
  snprintf(version, sizeof(version), "%d", d->version);
  const char *params[] = {d->display_name, d->description,  d->audience_url,
                          d->icon_url,     d->default_role, discoverable,
                          created_at,      rules,           d->domain_id,
                          version};
  int changed =
      d->version == 0
          ? run(st,
                "INSERT INTO domains (display_name, description, audience_url,"
                " icon_url, default_role, discoverable, created_at, rules,"
                " domain_id, version)"
                " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1)"
                " ON CONFLICT DO NOTHING",
                9, params, NULL, NULL)
          : run(st,
                "UPDATE domains SET display_name=$1, description=$2,"
                " audience_url=$3, icon_url=$4, default_role=$5,"
                " discoverable=$6, created_at=$7, rules=$8, version=version+1"
                " WHERE domain_id=$9 AND version=$10",
                10, params, NULL, NULL);
  free(rules);
  return put_result(changed);
}

/* Take from users the roles that a domain doesn't have. 0, or -1 */
static int take_gone_roles(ForgoAuthStore *st, const ForgoAuthStoreDomain *d) {
  const char *params[1 + FORGO_AUTH_STORE_MAX_DOMAIN_ROLES] = {d->domain_id};
  char sql[256] = "DELETE FROM user_roles WHERE domain_id=$1";
  for (int i = 0; i < d->num_roles; i++) {
    size_t n = strlen(sql);
    params[1 + i] = d->roles[i].name;
    snprintf(sql + n, sizeof(sql) - n, "%s$%d%s",
             i == 0 ? " AND role_name NOT IN (" : ", ", i + 2,
             i == d->num_roles - 1 ? ")" : "");
  }
  return run(st, sql, 1 + d->num_roles, params, NULL, NULL) < 0 ? -1 : 0;
}

int sql_put_domain(ForgoAuthStore *st, const ForgoAuthStoreDomain *d) {
  if (((SqlStore *)st)->begin(st) != 0)
    return -1;
  int rc = save_domain(st, d);
  if (rc == 0)
    rc = take_gone_roles(st, d);
  return finish(st, rc);
}

typedef struct {
  char (*ids)[FORGO_AUTH_STORE_MAX_ID];
  int count, failed;
} Ids;

static void id_row(void *arg, const char *const *cols) {
  Ids *l = arg;
  void *more = realloc(l->ids, (size_t)(l->count + 1) * sizeof(*l->ids));
  if (!more) {
    l->failed = 1;
    return;
  }
  l->ids = more;
  COPY(l->ids[l->count], cols[0]);
  l->count++;
}

/* No tokens for the clients of a domain until the transaction ends */
static int lock_clients_of(ForgoAuthStore *st, const char *domain_id) {
  Ids l = {0};
  int ok = run(st,
               "SELECT client_id FROM clients WHERE domain_id=$1"
               " ORDER BY client_id",
               1, &domain_id, id_row, &l) >= 0 &&
           !l.failed;
  for (int i = 0; ok && i < l.count; i++)
    ok = lock(st, SQL_LOCK_CLIENT, l.ids[i], 0) == 0;
  free(l.ids);
  return ok ? 0 : -1;
}

int sql_remove_domain(ForgoAuthStore *st, const char *id,
                      ForgoAuthStoreRemoved *removed) {
#define OF_ITS_CLIENTS                                                         \
  " WHERE client_id IN (SELECT client_id FROM clients WHERE domain_id=$1)"
  ForgoAuthStoreRemoved n = {0, 0};
  if (begin_ending(st) != 0)
    return -1;
  int ok =
      run_one(st, "DELETE FROM domains WHERE domain_id=$1", id) == 1 &&
      lock_clients_of(st, id) == 0 &&
      run_one(st, "DELETE FROM sessions" OF_ITS_CLIENTS, id) >= 0 &&
      run_one(st, "DELETE FROM auth_codes" OF_ITS_CLIENTS, id) >= 0 &&
      run_one(st, "DELETE FROM device_codes" OF_ITS_CLIENTS, id) >= 0 &&
      (n.clients = run_one(st, "DELETE FROM clients WHERE domain_id=$1", id)) >=
          0 &&
      (n.user_roles =
           run_one(st, "DELETE FROM user_roles WHERE domain_id=$1", id)) >= 0;
#undef OF_ITS_CLIENTS
  if (finish(st, ok ? 0 : -1) != 0)
    return -1;
  if (removed)
    *removed = n;
  return 0;
}

int sql_list_domains(ForgoAuthStore *st, ForgoAuthStoreDomain *out, int max) {
  char rest[64];
  snprintf(rest, sizeof(rest), "ORDER BY domain_id LIMIT %d", max);
  return select_domains(st, rest, 0, NULL, out, max);
}

int sql_list_domains_q(ForgoAuthStore *st, const ForgoAuthStoreListQuery *q,
                       ForgoAuthStoreDomain *out, int max,
                       ForgoAuthStoreListResult *result) {
  char rest[2400];
  SqlFilter f = {0};
  *result = (ForgoAuthStoreListResult){0, 0};
  sql_filter_search(&f, q->search, "domain_id", "display_name", NULL);
  int rc = page(st, "domains", &f,
                sorted_by(q, "display_name") ? "display_name"
                : sorted_by(q, "domain_id")  ? "domain_id"
                                             : "created_at",
                "domain_id", q, max, rest, sizeof(rest), &result->total);
  int count = rc < 0 ? -1 : select_domains(st, rest, f.n, f.params, out, max);
  result->count = count < 0 ? 0 : count;
  return count;
}

/* ---- User roles ---- */

int sql_add_user_role(ForgoAuthStore *st, const char *user_id,
                      const char *domain_id, const char *role_name) {
  char now[24];
  snprintf(now, sizeof(now), "%lld", (long long)time(NULL));
  const char *params[] = {user_id, domain_id, role_name, now};
  return put_result(
      run(st,
          "INSERT INTO user_roles (user_id, domain_id, role_name, assigned_at)"
          " VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
          4, params, NULL, NULL));
}

int sql_remove_user_role(ForgoAuthStore *st, const char *user_id,
                         const char *domain_id, const char *role_name) {
  const char *params[] = {user_id, domain_id, role_name};
  return run(st,
             "DELETE FROM user_roles"
             " WHERE user_id=$1 AND domain_id=$2 AND role_name=$3",
             3, params, NULL, NULL) == 1
             ? 0
             : -1;
}

static void user_role_row(void *arg, const char *const *cols) {
  Rows *rows = arg;
  if (rows->count >= rows->max)
    return;
  ForgoAuthStoreUserRole *r =
      (ForgoAuthStoreUserRole *)rows->out + rows->count++;
  memset(r, 0, sizeof(*r));
  COPY(r->user_id, cols[0]);
  COPY(r->domain_id, cols[1]);
  COPY(r->role_name, cols[2]);
  r->assigned_at = (time_t)atoll(cols[3]);
  r->occupied = 1;
}

int sql_list_user_roles(ForgoAuthStore *st, const char *user_id,
                        const char *domain_id, ForgoAuthStoreUserRole *out,
                        int max) {
  const char *params[2];
  int n = 0;
  if (user_id)
    params[n++] = user_id;
  if (domain_id)
    params[n++] = domain_id;
  char sql[256];
  snprintf(sql, sizeof(sql),
           "SELECT user_id, domain_id, role_name, assigned_at FROM user_roles"
           "%s%s ORDER BY user_id, domain_id, role_name LIMIT %d",
           user_id ? " WHERE user_id=$1" : "",
           !domain_id ? ""
           : user_id  ? " AND domain_id=$2"
                      : " WHERE domain_id=$1",
           max);
  Rows rows = {.out = out, .max = max};
  return run(st, sql, n, params, user_role_row, &rows) < 0 ? -1 : rows.count;
}

/* ---- Logins ---- */

int sql_is_family_active(ForgoAuthStore *st, const char *session_id) {
  return run_one(st,
                 "SELECT 1 FROM sessions WHERE session_id=$1 AND revoked=0"
                 " LIMIT 1",
                 session_id);
}

/* Take what may be used once, and save the session it gives. An UPDATE or
   DELETE doesn't see a row that is inserted while it waits, so without the
   locks a session saved at that moment would miss its end. */
static int take_once(ForgoAuthStore *st, const char *sql, const char *key,
                     const ForgoAuthStoreSession *next) {
  if (((SqlStore *)st)->begin(st) != 0)
    return -1;
  int taken = lock(st, SQL_LOCK_LOGIN, next->session_id, 0) == 0 &&
                      lock(st, SQL_LOCK_USER, next->user_id, 1) == 0 &&
                      lock(st, SQL_LOCK_CLIENT, next->client_id, 1) == 0
                  ? run_one(st, sql, key)
                  : -1;
  int saved = taken == 1 && st->ops->add_session(st, next) == 0;
  if (finish(st, saved ? 0 : -1) == 0)
    return 0;
  return taken == 0 ? 1 : -1;
}

int sql_consume_auth_code(ForgoAuthStore *st, const char *code,
                          const ForgoAuthStoreSession *next) {
  return take_once(st, "UPDATE auth_codes SET used=1 WHERE code=$1 AND used=0",
                   code, next);
}

int sql_consume_device_code(ForgoAuthStore *st, const char *dc,
                            const ForgoAuthStoreSession *next) {
  return take_once(
      st, "DELETE FROM device_codes WHERE device_code=$1 AND authorized=1", dc,
      next);
}

int sql_consume_session(ForgoAuthStore *st, const char *refresh_token,
                        const ForgoAuthStoreSession *next) {
  return take_once(
      st, "UPDATE sessions SET revoked=1 WHERE refresh_token=$1 AND revoked=0",
      refresh_token, next);
}

int sql_approve_device_code(ForgoAuthStore *st, const char *uc,
                            const char *user_id, const char *scope) {
  const char *params[] = {user_id, scope, uc};
  return run(st,
             "UPDATE device_codes SET authorized=1, user_id=$1, scope=$2"
             " WHERE user_code=$3 AND authorized=0",
             3, params, NULL, NULL) == 1
             ? 0
             : -1;
}

int sql_revoke_session_family(ForgoAuthStore *st, const char *session_id) {
  if (begin_ending(st) != 0)
    return -1;
  return finish(st, lock(st, SQL_LOCK_LOGIN, session_id, 0) == 0
                        ? run_one(st,
                                  "UPDATE sessions SET revoked=1"
                                  " WHERE session_id=$1 AND revoked=0",
                                  session_id)
                        : -1);
}

/* Within a transaction. How many sessions, or -1 */
static int end_logins(ForgoAuthStore *st, const char *user_id) {
  /* A used code stays: it tells when it comes back */
  int ok =
      lock(st, SQL_LOCK_USER, user_id, 0) == 0 &&
      run_one(st, "DELETE FROM auth_codes WHERE user_id=$1 AND used=0",
              user_id) >= 0 &&
      run_one(st, "DELETE FROM device_codes WHERE user_id=$1", user_id) >= 0;
  return ok ? run_one(st,
                      "UPDATE sessions SET revoked=1"
                      " WHERE user_id=$1 AND revoked=0",
                      user_id)
            : -1;
}

int sql_revoke_sessions_for_user(ForgoAuthStore *st, const char *user_id) {
  if (begin_ending(st) != 0)
    return -1;
  return finish(st, end_logins(st, user_id));
}

int sql_use_recovery_code(ForgoAuthStore *st, const char *user_id, int index,
                          int new_status) {
  char bit[12], status[12];
  snprintf(bit, sizeof(bit), "%d", 1 << index);
  snprintf(status, sizeof(status), "%d", new_status);
  const char *params[] = {bit, status, user_id};
  if (begin_ending(st) != 0)
    return -1;
  int ok =
      run(st,
          "UPDATE users SET recovery_used_mask="
          "recovery_used_mask | CAST($1 AS INTEGER), status=CAST($2 AS INTEGER)"
          " WHERE user_id=$3 AND (recovery_used_mask & CAST($1 AS INTEGER))=0"
          " AND status NOT IN (0, 2)",
          3, params, NULL, NULL) == 1 &&
      run_one(st, "DELETE FROM user_sessions WHERE user_id=$1", user_id) >= 0 &&
      end_logins(st, user_id) >= 0;
  return finish(st, ok ? 0 : -1);
}

/* ---- Users ---- */

int sql_remove_user(ForgoAuthStore *st, const char *user_id) {
  static const char *const THEIRS[] = {
      "DELETE FROM user_sessions WHERE user_id=$1",
      "DELETE FROM sessions WHERE user_id=$1",
      "DELETE FROM auth_codes WHERE user_id=$1",
      "DELETE FROM device_codes WHERE user_id=$1",
      "DELETE FROM user_roles WHERE user_id=$1",
      "DELETE FROM email_codes WHERE user_id=$1",
      "DELETE FROM login_failures WHERE user_id=$1",
  };
  if (begin_ending(st) != 0)
    return -1;
  /* The user last: a database made from migrations/ insists on it */
  int ok = lock(st, SQL_LOCK_USER, user_id, 0) == 0;
  for (size_t i = 0; ok && i < sizeof(THEIRS) / sizeof(THEIRS[0]); i++)
    ok = run_one(st, THEIRS[i], user_id) >= 0;
  ok = ok && run_one(st, "DELETE FROM users WHERE user_id=$1", user_id) == 1;
  return finish(st, ok ? 0 : -1);
}

int sql_redeem_invite(ForgoAuthStore *st, const char *code, time_t now,
                      const ForgoAuthStoreUser *u) {
  char when[24];
  snprintf(when, sizeof(when), "%lld", (long long)now);
  const char *invite[] = {code, when}, *name[] = {u->username, code};
  if (((SqlStore *)st)->begin(st) != 0)
    return -1;
  int used = run(st,
                 "UPDATE invites SET used=1"
                 " WHERE code=$1 AND used=0 AND expires_at>=$2",
                 2, invite, NULL, NULL);
  int ok = used == 1 && st->ops->add_user(st, u) == 0 &&
           run(st,
               "DELETE FROM reserved_usernames WHERE username=$1 AND username="
               "(SELECT reserved_username FROM invites WHERE code=$2)",
               2, name, NULL, NULL) >= 0;
  if (finish(st, ok ? 0 : -1) == 0)
    return 0;
  return used == 0 ? 1 : -1;
}

int sql_count_login_failure(ForgoAuthStore *st, const char *user_id,
                            const char *place, int max, time_t now) {
#define IS_OLD "login_failures.last_at<CAST($3 AS BIGINT)-2592000"
#define IS_LAST "login_failures.attempts+1>=CAST($4 AS BIGINT)"
  char when[24], most[12];
  snprintf(when, sizeof(when), "%lld", (long long)now);
  snprintf(most, sizeof(most), "%d", max);
  const char *params[] = {user_id, place, when, most};
  return run(st,
             "INSERT INTO login_failures"
             " (user_id, place, attempts, locks, locked_until, last_at)"
             " VALUES ($1, $2, 1, 0, 0, CAST($3 AS BIGINT))"
             " ON CONFLICT (user_id, place) DO UPDATE SET"
             " attempts=CASE WHEN " IS_OLD " THEN 1 WHEN " IS_LAST
             " THEN 0 ELSE login_failures.attempts+1 END,"
             " locks=CASE WHEN " IS_OLD " THEN 0 WHEN " IS_LAST
             " THEN login_failures.locks+1 ELSE login_failures.locks END,"
             " locked_until=CASE WHEN " IS_OLD " THEN 0 WHEN " IS_LAST
             " THEN CAST($3 AS BIGINT)+CASE WHEN login_failures.locks>=8"
             " THEN 86400 ELSE 300<<login_failures.locks END"
             " ELSE login_failures.locked_until END,"
             " last_at=CAST($3 AS BIGINT)",
             4, params, NULL, NULL) == 1
             ? 0
             : -1;
#undef IS_OLD
#undef IS_LAST
}

int sql_is_login_locked(ForgoAuthStore *st, const char *user_id,
                        const char *place, time_t now) {
  char when[24];
  snprintf(when, sizeof(when), "%lld", (long long)now);
  const char *params[] = {user_id, place, when};
  return run(st,
             "SELECT 1 FROM login_failures"
             " WHERE user_id=$1 AND place=$2 AND locked_until>$3",
             3, params, NULL, NULL);
}

int sql_clear_login_failures(ForgoAuthStore *st, const char *user_id,
                             const char *place) {
  const char *params[] = {user_id, place};
  return run(st, "DELETE FROM login_failures WHERE user_id=$1 AND place=$2", 2,
             params, NULL, NULL) < 0
             ? -1
             : 0;
}

int sql_use_totp_step(ForgoAuthStore *st, const char *user_id, uint64_t step) {
  char number[24];
  snprintf(number, sizeof(number), "%llu", (unsigned long long)step);
  const char *params[] = {number, user_id};
  return run(st,
             "UPDATE users SET totp_last_step=CAST($1 AS BIGINT)"
             " WHERE user_id=$2 AND totp_last_step<CAST($1 AS BIGINT)",
             2, params, NULL, NULL) == 1
             ? 0
             : -1;
}

/* ---- Settings ---- */

typedef struct {
  char *out;
  size_t cap;
} Text;

static void text_row(void *arg, const char *const *cols) {
  Text *t = arg;
  snprintf(t->out, t->cap, "%s", cols[0]);
}

int sql_get_setting(ForgoAuthStore *st, const char *name, char *out,
                    size_t cap) {
  Text t = {out, cap};
  out[0] = '\0';
  return run(st, "SELECT value FROM settings WHERE name=$1", 1, &name, text_row,
             &t);
}

int sql_set_setting(ForgoAuthStore *st, const char *name, const char *value,
                    const char *before) {
  if (!value[0]) {
    const char *params[] = {name, before};
    return run(st, "DELETE FROM settings WHERE name=$1 AND value=$2", 2, params,
               NULL, NULL) == 1
               ? 0
               : -1;
  }
  const char *params[] = {name, value, before};
  int changed =
      before[0]
          ? run(st, "UPDATE settings SET value=$2 WHERE name=$1 AND value=$3",
                3, params, NULL, NULL)
          : run(st,
                "INSERT INTO settings (name, value) VALUES ($1, $2)"
                " ON CONFLICT DO NOTHING",
                2, params, NULL, NULL);
  return changed == 1 ? 0 : -1;
}

int sql_next_setting(ForgoAuthStore *st, const char *prefix, const char *after,
                     char *out, size_t cap) {
  char length[12];
  snprintf(length, sizeof(length), "%zu", strlen(prefix));
  const char *params[] = {after, prefix};
  char sql[160];
  snprintf(sql, sizeof(sql),
           "SELECT name FROM settings WHERE name>$1 AND substr(name, 1, %s)=$2"
           " ORDER BY name LIMIT 1",
           length);
  Text t = {out, cap};
  out[0] = '\0';
  return run(st, sql, 2, params, text_row, &t);
}

/* ---- Upkeep ---- */

int sql_purge(ForgoAuthStore *st, time_t now) {
  /* A code that comes back after it was used says that somebody has a copy, so
     used ones stay for a day */
  static const struct {
    const char *sql;
    int after;
  } OLD[] = {
      {"DELETE FROM auth_codes WHERE expires_at<$1", 86400},
      {"DELETE FROM device_codes WHERE expires_at<$1", 3600},
      {"DELETE FROM email_codes WHERE expires_at<$1", 86400},
      {"DELETE FROM revoked_tokens WHERE expires_at<$1", 60},
      {"DELETE FROM sessions WHERE expires_at<$1", 60},
      {"DELETE FROM user_sessions WHERE expires_at<$1", 60},
      {"DELETE FROM login_failures WHERE last_at<$1", 2592000},
  };
  int total = 0;
  for (size_t i = 0; i < sizeof(OLD) / sizeof(OLD[0]); i++) {
    char before[24];
    snprintf(before, sizeof(before), "%lld", (long long)now - OLD[i].after);
    if (begin_ending(st) != 0)
      return -1;
    int n = finish(st, run_one(st, OLD[i].sql, before));
    if (n < 0)
      return -1;
    total += n;
  }
  return total;
}

const char *const SQL_INDEXES =
    "idx_auth_codes_expires ON auth_codes(expires_at);"
    "idx_auth_codes_client ON auth_codes(client_id);"
    "idx_auth_codes_user ON auth_codes(user_id);"
    "idx_device_codes_expires ON device_codes(expires_at);"
    "idx_device_codes_user_code ON device_codes(user_code);"
    "idx_device_codes_client ON device_codes(client_id);"
    "idx_device_codes_user ON device_codes(user_id);"
    "idx_sessions_family ON sessions(session_id);"
    "idx_sessions_user ON sessions(user_id);"
    "idx_sessions_client ON sessions(client_id);"
    "idx_sessions_expires ON sessions(expires_at);"
    "idx_revoked_tokens_expires ON revoked_tokens(expires_at);"
    "idx_users_created_at ON users(created_at);"
    "idx_users_status ON users(status);"
    "idx_user_sessions_user ON user_sessions(user_id);"
    "idx_user_sessions_expires ON user_sessions(expires_at);"
    "idx_email_codes_expires ON email_codes(expires_at);"
    "idx_login_failures_last ON login_failures(last_at);"
    "idx_clients_domain ON clients(domain_id);"
    "idx_user_roles_domain ON user_roles(domain_id, role_name);"
    "idx_audit_timestamp ON audit_events(timestamp);"
    "idx_audit_event ON audit_events(event);";

int sql_make_indexes(ForgoAuthStore *st) {
  char sql[160];
  for (const char *p = SQL_INDEXES; *p; p += strcspn(p, ";") + 1) {
    snprintf(sql, sizeof(sql), "CREATE INDEX IF NOT EXISTS %.*s",
             (int)strcspn(p, ";"), p);
    if (run(st, sql, 0, NULL, NULL, NULL) < 0)
      return -1;
  }

  /* One owner for each verified address. An older version could save several:
     that is for an admin to settle, and the server starts all the same. */
  int twice = 0;
  if (run(st, "DROP INDEX IF EXISTS idx_users_email_hash", 0, NULL, NULL,
          NULL) < 0 ||
      run(st,
          "SELECT COUNT(*) FROM (SELECT email_hash FROM users"
          " WHERE has_email=1 AND email_verified=1"
          " GROUP BY email_hash HAVING COUNT(*)>1) AS twice",
          0, NULL, number_row, &twice) < 0)
    return -1;
  if (twice > 0) {
    fprintf(stderr,
            "forgo: warning: %d email addresses are verified for more than one "
            "user. Until only one of them has it, new ones can appear\n",
            twice);
    return 1;
  }
  return run(st,
             "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_verified_email"
             " ON users(email_hash) WHERE has_email=1 AND email_verified=1",
             0, NULL, NULL, NULL) < 0
             ? -1
             : 0;
}

#endif
