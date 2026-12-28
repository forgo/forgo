/*
    forgo_auth_store_sql_lists.c
    ----------------------------
    Users, their browser sessions, invites, usernames and the audit log, one by
    one and in pages, in SQL that SQLite and PostgreSQL both take.
*/

#if defined(FORGO_SQLITE) || defined(FORGO_POSTGRES)

#include "forgo_auth_store_sql.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define COPY(field, value) snprintf(field, sizeof(field), "%s", value)

/* ---- What a list is about ---- */

void sql_filter_add(SqlFilter *f, const char *condition) {
  size_t n = strlen(f->where);
  if ((size_t)snprintf(f->where + n, sizeof(f->where) - n, "%s%s",
                       n ? " AND " : "WHERE ",
                       condition) >= sizeof(f->where) - n)
    f->failed = 1;
}

/* Keep a value for a parameter. Returns its number, or 0. */
static int param(SqlFilter *f, const char *value) {
  size_t len = strlen(value) + 1;
  if (f->n >= SQL_FILTER_PARAMS || len > sizeof(f->text) - f->used) {
    f->failed = 1;
    return 0;
  }
  char *copy = f->text + f->used;
  memcpy(copy, value, len);
  f->used += len;
  f->params[f->n] = copy;
  return ++f->n;
}

/* A pattern for LIKE that finds text as it is */
static int like_param(SqlFilter *f, const char *text) {
  char like[1024] = "%";
  size_t n = 1;
  for (size_t i = 0; text[i]; i++) {
    if (n + 4 > sizeof(like)) {
      f->failed = 1;
      return 0;
    }
    if (strchr("%_\\", text[i]))
      like[n++] = '\\';
    like[n++] = text[i];
  }
  like[n++] = '%';
  like[n] = '\0';
  return param(f, like);
}

void sql_filter_search(SqlFilter *f, const char *search, const char *col1,
                       const char *col2, const char *col3) {
  if (!search || !search[0])
    return;
  const char *cols[] = {col1, col2, col3};
  char sql[384] = "(";
  int p = like_param(f, search);
  for (int i = 0; i < 3 && cols[i]; i++) {
    size_t n = strlen(sql);
    snprintf(sql + n, sizeof(sql) - n,
             "%slower(%s) LIKE lower($%d) ESCAPE '\\'", i ? " OR " : "",
             cols[i], p);
  }
  strcat(sql, ")");
  sql_filter_add(f, sql);
}

/* Of UTF-8, as the databases count */
static int characters(const char *text) {
  int n = 0;
  for (; *text; text++)
    n += ((unsigned char)*text & 0xc0) != 0x80;
  return n;
}

void sql_filter_words(SqlFilter *f, const char *col, const char *csv,
                      SqlMatch match) {
  char sql[1536] = "(";
  int any = 0;
  for (const char *p = csv; p && *p;) {
    p += strspn(p, ", ");
    size_t len = strcspn(p, ","), n = strlen(sql);
    char word[128];
    int number = 0;
    if (len == 0)
      continue;
    snprintf(word, sizeof(word), "%.*s", (int)len, p);
    if (len >= sizeof(word) || (match == SQL_IS_NUMBER &&
                                (strspn(word, "0123456789") != len || len > 9)))
      number = -1; /* nothing is like that */
    else
      number = param(f, word);
    const char * or = any ? " OR " : "";
    if (number < 0)
      snprintf(sql + n, sizeof(sql) - n, "%s1=0", or);
    else if (match == SQL_BEGINS)
      snprintf(sql + n, sizeof(sql) - n, "%ssubstr(%s, 1, %d)=$%d", or, col,
               characters(word), number);
    else
      snprintf(sql + n, sizeof(sql) - n, "%s%s=$%d", or, col, number);
    any = 1;
    p += len;
  }
  size_t n = strlen(sql);
  if (n + 2 > sizeof(sql))
    f->failed = 1;
  else if (any) {
    strcat(sql, ")");
    sql_filter_add(f, sql);
  }
}

void sql_filter_number(SqlFilter *f, const char *col, const char *op,
                       long long value) {
  char number[24], sql[128];
  snprintf(number, sizeof(number), "%lld", value);
  snprintf(sql, sizeof(sql), "%s%s$%d", col, op, param(f, number));
  sql_filter_add(f, sql);
}

/* ---- Reading ---- */

typedef void (*ReadRow)(void *record, const char *const *cols);

typedef struct {
  char *out;
  size_t size;
  int max, count;
  ReadRow read;
} Rows;

static void read_row(void *arg, const char *const *cols) {
  Rows *rows = arg;
  if (rows->count < rows->max)
    rows->read(rows->out + rows->size * (size_t)rows->count++, cols);
}

static void number_row(void *arg, const char *const *cols) {
  *(int *)arg = atoi(cols[0]);
}

/* Write a hex text's bytes. Returns how many: 0 if it isn't one, or too long. */
static size_t from_hex(const char *hex, uint8_t *out, size_t cap) {
  size_t len = strlen(hex);
  if (len % 2 != 0 || len / 2 > cap ||
      strspn(hex, "0123456789abcdefABCDEF") != len)
    return 0;
  for (size_t i = 0; i < len / 2; i++) {
    char byte[3] = {hex[2 * i], hex[2 * i + 1], 0};
    out[i] = (uint8_t)strtoul(byte, NULL, 16);
  }
  return len / 2;
}

/* A table, and how a row of it becomes a record */
typedef struct {
  const char *name, *key; /* the key puts equal ones in a certain order */
  const char *columns;    /* those in {} are bytes, and come as hex */
  size_t size;
  ReadRow read;
  const char *sorted[8]; /* by which a page may be sorted. First: by default */
} Table;

/* "SELECT ... FROM table rest" for the backend at hand */
static int select_rows(ForgoAuthStore *st, const Table *t, const char *rest,
                       int n, const char *const *params, void *out, int max) {
  SqlStore *ss = (SqlStore *)st;
  char sql[4096] = "SELECT ";
  size_t at = strlen(sql);
  for (const char *p = t->columns; *p; p++) {
    const char *piece = *p == '{'   ? ss->hex_before
                        : *p == '}' ? ss->hex_after
                                    : NULL;
    at += (size_t)snprintf(sql + at, sizeof(sql) - at, piece ? "%s" : "%.1s",
                           piece ? piece : p);
  }
  if ((size_t)snprintf(sql + at, sizeof(sql) - at, " FROM %s %s", t->name,
                       rest) >= sizeof(sql) - at)
    return -1;
  Rows rows = {.out = out, .size = t->size, .max = max, .read = t->read};
  return ss->run(st, sql, n, params, read_row, &rows) < 0 ? -1 : rows.count;
}

static int select_where(ForgoAuthStore *st, const Table *t, const SqlFilter *f,
                        const char *order, void *out, int max) {
  char rest[2400];
  if (f->failed)
    return -1;
  snprintf(rest, sizeof(rest), "%s ORDER BY %s LIMIT %d", f->where, order, max);
  return select_rows(st, t, rest, f->n, f->params, out, max);
}

/* One page of what the filter lets through, and how many there are of it */
static int select_page(ForgoAuthStore *st, const Table *t, const SqlFilter *f,
                       const ForgoAuthStoreListQuery *q, void *out, int max,
                       ForgoAuthStoreListResult *result) {
  char rest[2400];
  *result = (ForgoAuthStoreListResult){0, 0};
  snprintf(rest, sizeof(rest), "SELECT COUNT(*) FROM %s %s", t->name, f->where);
  if (f->failed ||
      ((SqlStore *)st)
              ->run(st, rest, f->n, f->params, number_row, &result->total) < 0)
    return -1;
  if (max <= 0)
    return 0;

  const char *by = t->sorted[0];
  for (int i = 0; q->sort_col && i < 8 && t->sorted[i]; i++)
    if (strcmp(q->sort_col, t->sorted[i]) == 0)
      by = t->sorted[i];
  const char *dir = q->sort_dir == FORGO_AUTH_STORE_SORT_DESC ? "DESC" : "ASC";
  snprintf(rest, sizeof(rest), "%s ORDER BY %s %s, %s %s LIMIT %d OFFSET %d",
           f->where, by, dir, t->key, dir,
           q->limit > 0 && q->limit < max ? q->limit : max,
           q->offset > 0 ? q->offset : 0);
  int count = select_rows(st, t, rest, f->n, f->params, out, max);
  result->count = count < 0 ? 0 : count;
  return count;
}

/* ---- Users ---- */

static void user_row(void *record, const char *const *cols) {
  ForgoAuthStoreUser *u = record;
  memset(u, 0, sizeof(*u));
  COPY(u->user_id, cols[0]);
  COPY(u->username, cols[1]);
  COPY(u->display_name, cols[2]);
  u->has_email = atoi(cols[3]);
  from_hex(cols[4], u->email_hash, sizeof(u->email_hash));
  u->email_enc_len = from_hex(cols[5], u->email_enc, sizeof(u->email_enc));
  from_hex(cols[6], u->email_nonce, sizeof(u->email_nonce));
  from_hex(cols[7], u->email_tag, sizeof(u->email_tag));
  u->email_verified = atoi(cols[8]);
  u->totp_secret_enc_len =
      from_hex(cols[9], u->totp_secret_enc, sizeof(u->totp_secret_enc));
  from_hex(cols[10], u->totp_nonce, sizeof(u->totp_nonce));
  from_hex(cols[11], u->totp_tag, sizeof(u->totp_tag));
  u->totp_last_step = strtoull(cols[12], NULL, 10);
  u->recovery_codes_enc_len =
      from_hex(cols[13], u->recovery_codes_enc, sizeof(u->recovery_codes_enc));
  from_hex(cols[14], u->recovery_nonce, sizeof(u->recovery_nonce));
  from_hex(cols[15], u->recovery_tag, sizeof(u->recovery_tag));
  u->recovery_used_mask = (uint16_t)atoi(cols[16]);
  u->status = atoi(cols[17]);
  u->created_at = (time_t)atoll(cols[18]);
  u->expires_at = (time_t)atoll(cols[19]);
  u->occupied = 1;
}

static const Table USERS = {
    "users",
    "user_id",
    "user_id, username, display_name, has_email, {email_hash}, {email_enc},"
    " {email_nonce}, {email_tag}, email_verified, {totp_secret_enc},"
    " {totp_nonce}, {totp_tag}, totp_last_step, {recovery_codes_enc},"
    " {recovery_nonce}, {recovery_tag}, recovery_used_mask, status,"
    " created_at, expires_at",
    sizeof(ForgoAuthStoreUser),
    user_row,
    {"created_at", "username", "display_name", "status", "user_id"}};

static const ForgoAuthStoreUser *
find_user_by(ForgoAuthStore *st, const char *where, const char *value) {
  ForgoAuthStoreUser *found = &((SqlStore *)st)->found_user;
  return select_rows(st, &USERS, where, 1, &value, found, 1) == 1 ? found
                                                                  : NULL;
}

const ForgoAuthStoreUser *sql_find_user(ForgoAuthStore *st,
                                        const char *user_id) {
  return find_user_by(st, "WHERE user_id=$1", user_id);
}

const ForgoAuthStoreUser *sql_find_user_by_username(ForgoAuthStore *st,
                                                    const char *username) {
  return find_user_by(st, "WHERE username=$1", username);
}

const ForgoAuthStoreUser *sql_find_user_by_email_hash(ForgoAuthStore *st,
                                                      const uint8_t hash[32]) {
  char hex[65], where[128];
  for (int i = 0; i < 32; i++)
    snprintf(hex + 2 * i, 3, "%02x", hash[i]);
  snprintf(where, sizeof(where),
           "WHERE has_email=1 AND email_verified=1 AND email_hash=%s",
           ((SqlStore *)st)->hex_to_hash);
  return find_user_by(st, where, hex);
}

int sql_list_users(ForgoAuthStore *st, ForgoAuthStoreUser *out, int max) {
  const SqlFilter all = {0};
  return select_where(st, &USERS, &all, "user_id", out, max);
}

int sql_list_users_q(ForgoAuthStore *st, const ForgoAuthStoreListQuery *q,
                     ForgoAuthStoreUser *out, int max,
                     ForgoAuthStoreListResult *result) {
  SqlFilter f = {0};
  sql_filter_search(&f, q->search, "username", "display_name", NULL);
  if (q->status_csv && q->status_csv[0])
    sql_filter_words(&f, "status", q->status_csv, SQL_IS_NUMBER);
  else if (q->status_filter >= 0)
    sql_filter_number(&f, "status", "=", q->status_filter);
  return select_page(st, &USERS, &f, q, out, max, result);
}

/* ---- Browser sessions ---- */

static void user_session_row(void *record, const char *const *cols) {
  ForgoAuthStoreUserSession *s = record;
  memset(s, 0, sizeof(*s));
  COPY(s->session_id, cols[0]);
  COPY(s->user_id, cols[1]);
  COPY(s->auth_method, cols[2]);
  s->created_at = (time_t)atoll(cols[3]);
  s->expires_at = (time_t)atoll(cols[4]);
  COPY(s->ip, cols[5]);
  COPY(s->user_agent, cols[6]);
  s->occupied = 1;
}

static const Table USER_SESSIONS = {
    "user_sessions",
    "session_id",
    "session_id, user_id, auth_method, created_at, expires_at, ip, user_agent",
    sizeof(ForgoAuthStoreUserSession),
    user_session_row,
    {"created_at", "user_id", "auth_method", "expires_at"}};

int sql_list_user_sessions(ForgoAuthStore *st, const char *user_id,
                           ForgoAuthStoreUserSession *out, int max) {
  SqlFilter f = {0};
  sql_filter_number(&f, "expires_at", ">", (long long)time(NULL));
  char sql[32];
  snprintf(sql, sizeof(sql), "user_id=$%d", param(&f, user_id));
  sql_filter_add(&f, sql);
  return select_where(st, &USER_SESSIONS, &f, "created_at DESC, session_id",
                      out, max);
}

int sql_list_user_sessions_q(ForgoAuthStore *st,
                             const ForgoAuthStoreListQuery *q,
                             ForgoAuthStoreUserSession *out, int max,
                             ForgoAuthStoreListResult *result) {
  SqlFilter f = {0};
  sql_filter_number(&f, "expires_at", ">", (long long)time(NULL));
  sql_filter_search(&f, q->search, "user_id", "auth_method", NULL);
  sql_filter_words(&f, "auth_method", q->method, SQL_IS);
  return select_page(st, &USER_SESSIONS, &f, q, out, max, result);
}

/* ---- Invites ---- */

static void invite_row(void *record, const char *const *cols) {
  ForgoAuthStoreInvite *i = record;
  memset(i, 0, sizeof(*i));
  COPY(i->code, cols[0]);
  i->email_enc_len = from_hex(cols[1], i->email_enc, sizeof(i->email_enc));
  from_hex(cols[2], i->email_nonce, sizeof(i->email_nonce));
  from_hex(cols[3], i->email_tag, sizeof(i->email_tag));
  i->has_email = atoi(cols[4]);
  COPY(i->reserved_username, cols[5]);
  COPY(i->created_by, cols[6]);
  i->expires_at = (time_t)atoll(cols[7]);
  i->used = atoi(cols[8]);
  i->occupied = 1;
}

static const Table INVITES = {
    "invites",
    "code",
    "code, {email_enc}, {email_nonce}, {email_tag}, has_email,"
    " reserved_username, created_by, expires_at, used",
    sizeof(ForgoAuthStoreInvite),
    invite_row,
    {"expires_at", "code", "reserved_username"}};

const ForgoAuthStoreInvite *sql_find_invite(ForgoAuthStore *st,
                                            const char *code) {
  ForgoAuthStoreInvite *found = &((SqlStore *)st)->found_invite;
  return select_rows(st, &INVITES, "WHERE code=$1", 1, &code, found, 1) == 1
             ? found
             : NULL;
}

int sql_list_invites(ForgoAuthStore *st, ForgoAuthStoreInvite *out, int max) {
  const SqlFilter all = {0};
  return select_where(st, &INVITES, &all, "code", out, max);
}

int sql_list_invites_q(ForgoAuthStore *st, const ForgoAuthStoreListQuery *q,
                       ForgoAuthStoreInvite *out, int max,
                       ForgoAuthStoreListResult *result) {
  SqlFilter f = {0};
  sql_filter_search(&f, q->search, "code", "reserved_username", NULL);
  return select_page(st, &INVITES, &f, q, out, max, result);
}

static int in_transaction(ForgoAuthStore *st, int ok) {
  SqlStore *ss = (SqlStore *)st;
  if (ok && ss->commit(st) == 0)
    return 0;
  ss->rollback(st);
  return -1;
}

int sql_add_invite(ForgoAuthStore *st, const ForgoAuthStoreInvite *i) {
  SqlStore *ss = (SqlStore *)st;
  char enc[2 * sizeof(i->email_enc) + 1] = "", nonce[25], tag[33];
  char has_email[12], expires_at[24], used[12], now[24], sql[512];
  for (size_t n = 0; n < i->email_enc_len; n++)
    snprintf(enc + 2 * n, 3, "%02x", i->email_enc[n]);
  for (int n = 0; n < 12; n++)
    snprintf(nonce + 2 * n, 3, "%02x", i->email_nonce[n]);
  for (int n = 0; n < 16; n++)
    snprintf(tag + 2 * n, 3, "%02x", i->email_tag[n]);
  snprintf(has_email, sizeof(has_email), "%d", i->has_email);
  snprintf(expires_at, sizeof(expires_at), "%lld", (long long)i->expires_at);
  snprintf(used, sizeof(used), "%d", i->used);
  snprintf(now, sizeof(now), "%lld", (long long)time(NULL));
  const char *invite[] = {i->code,       enc,        nonce,
                          tag,           has_email,  i->reserved_username,
                          i->created_by, expires_at, used};
  const char *name[] = {i->reserved_username, FORGO_AUTH_STORE_FOR_INVITE,
                        i->code, now};
  const char *open[] = {i->reserved_username, now};
  const char *b = ss->bytes_before, *a = ss->bytes_after;
  snprintf(sql, sizeof(sql),
           "INSERT INTO invites (code, email_enc, email_nonce, email_tag,"
           " has_email, reserved_username, created_by, expires_at, used)"
           " VALUES ($1, %s$2%s, %s$3%s, %s$4%s, $5, $6, $7, $8, $9)",
           b, a, b, a, b, a);
  if (ss->begin(st) != 0)
    return -1;
  /* One name, one invite */
  int others = 0;
  if (i->reserved_username[0] && ss->lock &&
      ss->lock(st, SQL_LOCK_NAME, i->reserved_username, 0) != 0)
    others = -1;
  else if (i->reserved_username[0])
    others = ss->run(st,
                     "SELECT 1 FROM invites WHERE reserved_username=$1"
                     " AND used=0 AND expires_at>=$2 LIMIT 1",
                     2, open, NULL, NULL);
  if (others != 0) {
    ss->rollback(st);
    return others;
  }
  int ok = ss->run(st, sql, 9, invite, NULL, NULL) == 1;
  if (ok && i->reserved_username[0])
    ok = ss->run(st,
                 "INSERT INTO reserved_usernames"
                 " (username, reason, invite_code, created_at)"
                 " VALUES ($1, $2, $3, $4) ON CONFLICT (username)"
                 " DO UPDATE SET invite_code=excluded.invite_code",
                 4, name, NULL, NULL) == 1;
  return in_transaction(st, ok);
}

int sql_remove_invite(ForgoAuthStore *st, const char *code) {
  SqlStore *ss = (SqlStore *)st;
  const char *params[] = {code, FORGO_AUTH_STORE_FOR_INVITE};
  if (ss->begin(st) != 0)
    return -1;
  int ok = ss->run(st, "DELETE FROM invites WHERE code=$1", 1, params, NULL,
                   NULL) == 1 &&
           ss->run(st,
                   "DELETE FROM reserved_usernames"
                   " WHERE invite_code=$1 AND reason=$2",
                   2, params, NULL, NULL) >= 0 &&
           ss->run(st,
                   "UPDATE reserved_usernames SET invite_code=''"
                   " WHERE invite_code=$1",
                   1, params, NULL, NULL) >= 0;
  return in_transaction(st, ok);
}

/* ---- Usernames that nobody can choose ---- */

static void reserved_row(void *record, const char *const *cols) {
  ForgoAuthStoreReservedUsername *r = record;
  memset(r, 0, sizeof(*r));
  COPY(r->username, cols[0]);
  COPY(r->reason, cols[1]);
  COPY(r->invite_code, cols[2]);
  r->created_at = (time_t)atoll(cols[3]);
  r->occupied = 1;
}

static void blocked_row(void *record, const char *const *cols) {
  ForgoAuthStoreBlockedUsername *b = record;
  memset(b, 0, sizeof(*b));
  COPY(b->username, cols[0]);
  COPY(b->reason, cols[1]);
  b->created_at = (time_t)atoll(cols[2]);
  b->occupied = 1;
}

static const Table RESERVED = {"reserved_usernames",
                               "username",
                               "username, reason, invite_code, created_at",
                               sizeof(ForgoAuthStoreReservedUsername),
                               reserved_row,
                               {"username", "created_at"}};
static const Table BLOCKED = {"blocked_usernames",
                              "username",
                              "username, reason, created_at",
                              sizeof(ForgoAuthStoreBlockedUsername),
                              blocked_row,
                              {"username", "created_at"}};

const ForgoAuthStoreReservedUsername *
sql_find_reserved_username(ForgoAuthStore *st, const char *username) {
  ForgoAuthStoreReservedUsername *found = &((SqlStore *)st)->found_reserved;
  return select_rows(st, &RESERVED, "WHERE username=$1", 1, &username, found,
                     1) == 1
             ? found
             : NULL;
}

const ForgoAuthStoreBlockedUsername *
sql_find_blocked_username(ForgoAuthStore *st, const char *username) {
  ForgoAuthStoreBlockedUsername *found = &((SqlStore *)st)->found_blocked;
  return select_rows(st, &BLOCKED, "WHERE username=$1", 1, &username, found,
                     1) == 1
             ? found
             : NULL;
}

int sql_list_reserved_usernames(ForgoAuthStore *st,
                                ForgoAuthStoreReservedUsername *out, int max) {
  const SqlFilter all = {0};
  return select_where(st, &RESERVED, &all, "username", out, max);
}

int sql_list_blocked_usernames(ForgoAuthStore *st,
                               ForgoAuthStoreBlockedUsername *out, int max) {
  const SqlFilter all = {0};
  return select_where(st, &BLOCKED, &all, "username", out, max);
}

int sql_list_reserved_usernames_q(ForgoAuthStore *st,
                                  const ForgoAuthStoreListQuery *q,
                                  ForgoAuthStoreReservedUsername *out, int max,
                                  ForgoAuthStoreListResult *result) {
  SqlFilter f = {0};
  sql_filter_search(&f, q->search, "username", NULL, NULL);
  return select_page(st, &RESERVED, &f, q, out, max, result);
}

int sql_list_blocked_usernames_q(ForgoAuthStore *st,
                                 const ForgoAuthStoreListQuery *q,
                                 ForgoAuthStoreBlockedUsername *out, int max,
                                 ForgoAuthStoreListResult *result) {
  SqlFilter f = {0};
  sql_filter_search(&f, q->search, "username", NULL, NULL);
  return select_page(st, &BLOCKED, &f, q, out, max, result);
}

int sql_add_reserved_username(ForgoAuthStore *st,
                              const ForgoAuthStoreReservedUsername *r) {
  char created_at[24];
  snprintf(created_at, sizeof(created_at), "%lld", (long long)r->created_at);
  const char *params[] = {r->username, r->reason, r->invite_code, created_at};
  return ((SqlStore *)st)
                     ->run(st,
                           "INSERT INTO reserved_usernames"
                           " (username, reason, invite_code, created_at)"
                           " VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
                           4, params, NULL, NULL) == 1
             ? 0
             : -1;
}

int sql_remove_reserved_username(ForgoAuthStore *st, const char *username) {
  SqlStore *ss = (SqlStore *)st;
  if (ss->begin(st) != 0)
    return -1;
  /* The invites first, as everywhere */
  int ok = ss->run(st,
                   "UPDATE invites SET reserved_username=''"
                   " WHERE reserved_username=$1 AND used=0",
                   1, &username, NULL, NULL) >= 0 &&
           ss->run(st, "DELETE FROM reserved_usernames WHERE username=$1", 1,
                   &username, NULL, NULL) == 1;
  return in_transaction(st, ok);
}

int sql_add_blocked_username(ForgoAuthStore *st,
                             const ForgoAuthStoreBlockedUsername *b) {
  char created_at[24];
  snprintf(created_at, sizeof(created_at), "%lld", (long long)b->created_at);
  const char *params[] = {b->username, b->reason, created_at};
  return ((SqlStore *)st)
                     ->run(st,
                           "INSERT INTO blocked_usernames"
                           " (username, reason, created_at)"
                           " VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                           3, params, NULL, NULL) == 1
             ? 0
             : -1;
}

int sql_remove_blocked_username(ForgoAuthStore *st, const char *username) {
  return ((SqlStore *)st)
                     ->run(st,
                           "DELETE FROM blocked_usernames WHERE username=$1", 1,
                           &username, NULL, NULL) == 1
             ? 0
             : -1;
}

/* ---- Audit log ---- */

static void audit_row(void *record, const char *const *cols) {
  ForgoAuthStoreAuditEvent *e = record;
  memset(e, 0, sizeof(*e));
  e->seq = atoi(cols[0]);
  e->timestamp = (time_t)atoll(cols[1]);
  COPY(e->event, cols[2]);
  COPY(e->actor_id, cols[3]);
  COPY(e->actor_type, cols[4]);
  COPY(e->target_id, cols[5]);
  COPY(e->ip, cols[6]);
  COPY(e->detail, cols[7]);
  e->severity = atoi(cols[8]);
  e->occupied = 1;
}

static const Table AUDIT = {
    "audit_events",
    "seq",
    "seq, timestamp, event, actor_id, actor_type, target_id, ip, detail,"
    " severity",
    sizeof(ForgoAuthStoreAuditEvent),
    audit_row,
    {"seq", "timestamp", "event", "severity", "actor_id"}};

static void audit_filter(SqlFilter *f, const ForgoAuthStoreAuditFilter *a) {
  if (!a)
    return;
  sql_filter_words(f, "event", a->event_prefix, SQL_BEGINS);
  if (a->since > 0)
    sql_filter_number(f, "timestamp", ">=", (long long)a->since);
  if (a->severity >= 0)
    sql_filter_number(f, "severity", "=", a->severity);
}

int sql_list_audit_events(ForgoAuthStore *st,
                          const ForgoAuthStoreAuditFilter *a,
                          ForgoAuthStoreAuditEvent *out, int max) {
  SqlFilter f = {0};
  audit_filter(&f, a);
  return select_where(st, &AUDIT, &f, "seq DESC", out, max);
}

int sql_list_audit_events_q(ForgoAuthStore *st,
                            const ForgoAuthStoreListQuery *q,
                            const ForgoAuthStoreAuditFilter *a,
                            ForgoAuthStoreAuditEvent *out, int max,
                            ForgoAuthStoreListResult *result) {
  SqlFilter f = {0};
  audit_filter(&f, a);
  sql_filter_search(&f, q->search, "event", "actor_id", "detail");
  return select_page(st, &AUDIT, &f, q, out, max, result);
}

int sql_count_audit_events(ForgoAuthStore *st, const char *event_prefix,
                           time_t since) {
  const ForgoAuthStoreAuditFilter a = {event_prefix, since, -1};
  const ForgoAuthStoreListQuery q = {0};
  ForgoAuthStoreListResult result;
  SqlFilter f = {0};
  audit_filter(&f, &a);
  return select_page(st, &AUDIT, &f, &q, NULL, 0, &result) < 0 ? -1
                                                               : result.total;
}

int sql_audit_event_seq(ForgoAuthStore *st) {
  int seq = 0;
  return ((SqlStore *)st)
                     ->run(st, "SELECT COALESCE(MAX(seq), 0) FROM audit_events",
                           0, NULL, number_row, &seq) < 0
             ? -1
             : seq;
}

#endif
