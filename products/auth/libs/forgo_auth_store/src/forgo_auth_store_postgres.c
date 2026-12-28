/*
    forgo_auth_store_postgres.c
    ---------------------------
    PostgreSQL storage backend for the OAuth server.

    Uses parameterized queries (PQexecParams) throughout.
    Compile with -DFORGO_POSTGRES and link against libpq.
*/

#ifdef FORGO_POSTGRES

#include "forgo_auth_store_sql.h"

#include <errno.h>
#include <libpq-fe.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* ========================================================================= */
/*  Hex helpers (for secret_hash binary <-> TEXT storage)                     */
/* ========================================================================= */

static void to_hex(const uint8_t *in, size_t len, char *out) {
  for (size_t i = 0; i < len; i++)
    snprintf(out + i * 2, 3, "%02x", in[i]);
}

/* ========================================================================= */
/*  Private store struct                                                     */
/* ========================================================================= */

typedef struct {
  SqlStore shared;
  PGconn *conn;
  char connstring[1024];
  int in_transaction;
  int patient;       /* no limits: for changes of the schema */
  time_t down_until; /* it couldn't be reached: not to be tried before */

  /* What find_* returned last, one of each kind */
  ForgoAuthStoreAuthCode result_auth_code;
  ForgoAuthStoreDeviceCode result_device_code;
  ForgoAuthStoreSession result_session;
  ForgoAuthStoreUserSession result_user_session;
} PgStore;

/* ========================================================================= */
/*  Connection management                                                    */
/* ========================================================================= */

/* A worker does one thing at a time, so nothing may take long: not a server
   that is gone, nor a lock that somebody holds. The first two limits are the
   server's own, in seconds. If it says nothing at all, WAIT_SEC ends it. */
#define STATEMENT_SEC 10
#define LOCK_SEC 4
#define WAIT_SEC 15

/* Wait for the answer to what was sent. NULL if there is none: then the
   connection is of no more use. */
static PGresult *pg_wait(PgStore *pg) {
  time_t end = time(NULL) + WAIT_SEC;
  PGresult *last = NULL, *res;
  for (;;) {
    while (PQisBusy(pg->conn)) {
      struct pollfd fd = {.fd = PQsocket(pg->conn), .events = POLLIN};
      time_t left = end - time(NULL);
      if (!pg->patient && left <= 0) {
        fprintf(stderr, "forgo_auth_store_postgres: no answer in %d seconds\n",
                WAIT_SEC);
        PQclear(last);
        PQfinish(pg->conn);
        pg->conn = NULL;
        pg->in_transaction = 0;
        pg->down_until = time(NULL) + 5;
        return NULL;
      }
      int rc = poll(&fd, 1, pg->patient ? 1000 : (int)left * 1000);
      if ((rc < 0 && errno != EINTR) ||
          (rc > 0 && PQconsumeInput(pg->conn) != 1))
        break;
    }
    if (!(res = PQgetResult(pg->conn)))
      return last;
    PQclear(last);
    last = res;
  }
}

/* One command, or several, without parameters */
static PGresult *pg_simple(PgStore *pg, const char *sql) {
  return PQsendQuery(pg->conn, sql) == 1 ? pg_wait(pg) : NULL;
}

static void pg_open(PgStore *pg) {
  /* What the address says itself counts before these */
  static const char *const NAMES[] = {"connect_timeout",
                                      "keepalives_idle",
                                      "keepalives_interval",
                                      "keepalives_count",
                                      "tcp_user_timeout",
                                      "application_name",
                                      "dbname",
                                      NULL};
  const char *values[] = {"5",     "30",         "10",           "3",
                          "15000", "forgo-auth", pg->connstring, NULL};
  time_t start = time(NULL);
  PQfinish(pg->conn);
  pg->in_transaction = 0;
  pg->conn = PQconnectdbParams(NAMES, values, 1);
  if (PQstatus(pg->conn) == CONNECTION_OK) {
    char sql[160];
    snprintf(sql, sizeof(sql),
             "SET statement_timeout='%ds'; SET lock_timeout='%ds';"
             " SET client_min_messages=warning",
             STATEMENT_SEC, LOCK_SEC);
    PGresult *res = pg_simple(pg, sql);
    if (PQresultStatus(res) == PGRES_COMMAND_OK) {
      PQclear(res);
      pg->down_until = 0;
      return;
    }
    PQclear(res);
  }
  fprintf(stderr, "forgo_auth_store_postgres: %s", PQerrorMessage(pg->conn));
  /* For as long as the try took: a worker must have time for other things */
  pg->down_until = time(NULL) + 1 + (time(NULL) - start);
}

static void pg_ensure_connection(PgStore *pg) {
  /* What is left of a transaction must not run alone on a new connection */
  if (pg->in_transaction)
    return;
  /* A connection that ended meanwhile says so once it is read from: first why,
     and then that it's over */
  if (PQstatus(pg->conn) == CONNECTION_OK && PQconsumeInput(pg->conn) == 1 &&
      PQconsumeInput(pg->conn) == 1 && PQstatus(pg->conn) == CONNECTION_OK)
    return;
  /* One request asks several times. If it can't be reached, that is said at
     once for a moment, and not after a wait each time. */
  if (time(NULL) < pg->down_until) {
    PQfinish(pg->conn);
    pg->conn = NULL;
    return;
  }
  pg_open(pg);
}

/* Run a statement with n text parameters, and notice when the database fails.
   It didn't when it refused what was asked: a value that is there already
   (class 23) or that it can't take (22). */
static PGresult *pg_exec(PgStore *pg, const char *sql, int n,
                         const char *const *params) {
  PGresult *res =
      PQsendQueryParams(pg->conn, sql, n, NULL, params, NULL, NULL, 0) == 1
          ? pg_wait(pg)
          : NULL;
  ExecStatusType status = PQresultStatus(res);
  if (status != PGRES_COMMAND_OK && status != PGRES_TUPLES_OK) {
    const char *state = PQresultErrorField(res, PG_DIAG_SQLSTATE);
    if (!state ||
        (strncmp(state, "23", 2) != 0 && strncmp(state, "22", 2) != 0)) {
      if (pg->conn)
        fprintf(stderr, "forgo_auth_store_postgres: %s",
                PQerrorMessage(pg->conn));
      pg->shared.base.failed = 1;
    }
  }
  return res;
}

/* BEGIN, COMMIT or ROLLBACK */
static int pg_command(PgStore *pg, const char *sql) {
  PGresult *res = pg_simple(pg, sql);
  /* COMMIT of a failed transaction succeeds, and says that it rolled back */
  int ok = PQresultStatus(res) == PGRES_COMMAND_OK &&
           strcmp(PQcmdStatus(res), sql) == 0;
  PQclear(res);
  pg->in_transaction = ok && strcmp(sql, "BEGIN") == 0;
  if (!ok && strcmp(sql, "ROLLBACK") != 0)
    pg->shared.base.failed = 1;
  return ok ? 0 : -1;
}

/* ========================================================================= */
/*  Schema initialization                                                    */
/* ========================================================================= */

static const char *const SCHEMA_SQL =
    "CREATE TABLE IF NOT EXISTS clients ("
    "  client_id TEXT PRIMARY KEY,"
    "  secret_hash TEXT,"
    "  has_secret INTEGER NOT NULL DEFAULT 0,"
    "  redirect_uri TEXT NOT NULL DEFAULT '',"
    "  confidential INTEGER NOT NULL DEFAULT 0,"
    "  grant_types INTEGER NOT NULL DEFAULT 0,"
    "  allowed_scopes TEXT NOT NULL DEFAULT '',"
    "  domain_id TEXT NOT NULL DEFAULT '',"
    "  description TEXT NOT NULL DEFAULT '',"
    "  version INTEGER NOT NULL DEFAULT 1"
    ");"
    "CREATE TABLE IF NOT EXISTS auth_codes ("
    "  code TEXT PRIMARY KEY,"
    "  client_id TEXT NOT NULL,"
    "  redirect_uri TEXT NOT NULL DEFAULT '',"
    "  code_challenge TEXT NOT NULL DEFAULT '',"
    "  scope TEXT NOT NULL DEFAULT '',"
    "  user_id TEXT NOT NULL DEFAULT '',"
    "  expires_at BIGINT NOT NULL,"
    "  used INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS device_codes ("
    "  device_code TEXT PRIMARY KEY,"
    "  user_code TEXT NOT NULL UNIQUE,"
    "  client_id TEXT NOT NULL,"
    "  scope TEXT NOT NULL DEFAULT '',"
    "  user_id TEXT NOT NULL DEFAULT '',"
    "  expires_at BIGINT NOT NULL,"
    "  last_poll BIGINT NOT NULL DEFAULT 0,"
    "  authorized INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS sessions ("
    "  session_id TEXT NOT NULL,"
    "  client_id TEXT NOT NULL,"
    "  user_id TEXT NOT NULL DEFAULT '',"
    "  scope TEXT NOT NULL DEFAULT '',"
    "  refresh_token TEXT PRIMARY KEY,"
    "  created_at BIGINT NOT NULL,"
    "  expires_at BIGINT NOT NULL,"
    "  revoked INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS revoked_tokens ("
    "  jti TEXT PRIMARY KEY,"
    "  expires_at BIGINT NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS users ("
    "  user_id TEXT PRIMARY KEY,"
    "  username TEXT NOT NULL UNIQUE,"
    "  display_name TEXT NOT NULL DEFAULT '',"
    "  has_email INTEGER NOT NULL DEFAULT 0,"
    "  email_hash TEXT,"
    "  email_enc TEXT,"
    "  email_nonce TEXT,"
    "  email_tag TEXT,"
    "  email_verified INTEGER NOT NULL DEFAULT 0,"
    "  totp_secret_enc TEXT,"
    "  totp_nonce TEXT,"
    "  totp_tag TEXT,"
    "  totp_last_step BIGINT NOT NULL DEFAULT 0,"
    "  recovery_codes_enc TEXT,"
    "  recovery_nonce TEXT,"
    "  recovery_tag TEXT,"
    "  recovery_used_mask INTEGER NOT NULL DEFAULT 0,"
    "  status INTEGER NOT NULL DEFAULT 0,"
    "  created_at BIGINT NOT NULL DEFAULT 0,"
    "  expires_at BIGINT NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS login_failures ("
    "  user_id TEXT NOT NULL,"
    "  place TEXT NOT NULL,"
    "  attempts INTEGER NOT NULL,"
    "  locks INTEGER NOT NULL,"
    "  locked_until BIGINT NOT NULL,"
    "  last_at BIGINT NOT NULL,"
    "  PRIMARY KEY (user_id, place)"
    ");"
    "CREATE TABLE IF NOT EXISTS user_sessions ("
    "  session_id TEXT PRIMARY KEY,"
    "  user_id TEXT NOT NULL,"
    "  auth_method TEXT NOT NULL DEFAULT '',"
    "  ip TEXT NOT NULL DEFAULT '',"
    "  user_agent TEXT NOT NULL DEFAULT '',"
    "  created_at BIGINT NOT NULL DEFAULT 0,"
    "  expires_at BIGINT NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS invites ("
    "  code TEXT PRIMARY KEY,"
    "  email_enc TEXT,"
    "  email_nonce TEXT,"
    "  email_tag TEXT,"
    "  has_email INTEGER NOT NULL DEFAULT 0,"
    "  reserved_username TEXT NOT NULL DEFAULT '',"
    "  created_by TEXT NOT NULL DEFAULT '',"
    "  expires_at BIGINT NOT NULL DEFAULT 0,"
    "  used INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS settings ("
    "  name TEXT PRIMARY KEY, value TEXT NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS email_codes ("
    "  user_id TEXT NOT NULL,"
    "  purpose TEXT NOT NULL,"
    "  nonce TEXT NOT NULL,"
    "  attempts INTEGER NOT NULL DEFAULT 0,"
    "  used INTEGER NOT NULL DEFAULT 0,"
    "  sent_at BIGINT NOT NULL DEFAULT 0,"
    "  expires_at BIGINT NOT NULL,"
    "  PRIMARY KEY (user_id, purpose)"
    ");"
    "CREATE TABLE IF NOT EXISTS reserved_usernames ("
    "  username TEXT PRIMARY KEY,"
    "  reason TEXT NOT NULL DEFAULT '',"
    "  invite_code TEXT NOT NULL DEFAULT '',"
    "  created_at BIGINT NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS blocked_usernames ("
    "  username TEXT PRIMARY KEY,"
    "  reason TEXT NOT NULL DEFAULT '',"
    "  created_at BIGINT NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS audit_events ("
    "  seq SERIAL PRIMARY KEY,"
    "  timestamp BIGINT NOT NULL,"
    "  event TEXT NOT NULL DEFAULT '',"
    "  actor_id TEXT NOT NULL DEFAULT '',"
    "  actor_type TEXT NOT NULL DEFAULT '',"
    "  target_id TEXT NOT NULL DEFAULT '',"
    "  ip TEXT NOT NULL DEFAULT '',"
    "  detail TEXT NOT NULL DEFAULT '',"
    "  severity INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS domains ("
    "  domain_id TEXT PRIMARY KEY,"
    "  display_name TEXT NOT NULL DEFAULT '',"
    "  description TEXT NOT NULL DEFAULT '',"
    "  audience_url TEXT NOT NULL DEFAULT '',"
    "  icon_url TEXT NOT NULL DEFAULT '',"
    "  default_role TEXT NOT NULL DEFAULT '',"
    "  discoverable INTEGER NOT NULL DEFAULT 0,"
    "  created_at BIGINT NOT NULL DEFAULT 0,"
    "  rules TEXT NOT NULL DEFAULT '',"
    "  version INTEGER NOT NULL DEFAULT 1"
    ");"
    "CREATE TABLE IF NOT EXISTS user_roles ("
    "  user_id TEXT NOT NULL,"
    "  domain_id TEXT NOT NULL DEFAULT '',"
    "  role_name TEXT NOT NULL,"
    "  assigned_at BIGINT NOT NULL DEFAULT 0,"
    "  PRIMARY KEY (user_id, domain_id, role_name)"
    ");"
    /* Columns added since, for databases made before them */
    "ALTER TABLE auth_codes"
    "  ADD COLUMN IF NOT EXISTS"
    "    nonce TEXT NOT NULL DEFAULT '';"
    "ALTER TABLE user_sessions"
    "  ADD COLUMN IF NOT EXISTS"
    "    pending_totp_hex TEXT NOT NULL DEFAULT '';"
    "ALTER TABLE clients"
    "  ADD COLUMN IF NOT EXISTS"
    "    domain_id TEXT NOT NULL DEFAULT '',"
    "  ADD COLUMN IF NOT EXISTS"
    "    description TEXT NOT NULL DEFAULT '',"
    "  ADD COLUMN IF NOT EXISTS"
    "    version INTEGER NOT NULL DEFAULT 1;"
    "ALTER TABLE domains"
    "  ADD COLUMN IF NOT EXISTS"
    "    description TEXT NOT NULL DEFAULT '',"
    "  ADD COLUMN IF NOT EXISTS"
    "    default_role TEXT NOT NULL DEFAULT '',"
    "  ADD COLUMN IF NOT EXISTS"
    "    discoverable INTEGER NOT NULL DEFAULT 0,"
    "  ADD COLUMN IF NOT EXISTS"
    "    rules TEXT NOT NULL DEFAULT '',"
    "  ADD COLUMN IF NOT EXISTS"
    "    version INTEGER NOT NULL DEFAULT 1;"
    "DO $$ BEGIN "
    /* Clients had a table of their own that said which domain
                       they belong to */
    "IF to_regclass('domain_clients') IS NOT NULL THEN"
    "  UPDATE clients SET domain_id=dc.domain_id"
    "    FROM (SELECT client_id, MIN(domain_id) AS domain_id"
    "      FROM domain_clients GROUP BY client_id) dc"
    "    WHERE dc.client_id=clients.client_id"
    "      AND clients.domain_id='';"
    "  DROP TABLE domain_clients;"
    "END IF;"
    /* Roles belonged to no domain */
    "IF NOT EXISTS (SELECT 1 FROM pg_attribute"
    "  WHERE attrelid='user_roles'::regclass"
    "    AND attname='domain_id' AND NOT attisdropped) THEN"
    "  ALTER TABLE user_roles"
    "    ADD COLUMN domain_id TEXT NOT NULL DEFAULT '',"
    "    DROP CONSTRAINT user_roles_pkey,"
    "    ADD PRIMARY KEY (user_id, domain_id, role_name);"
    "END IF; END $$;";

/* ========================================================================= */
/*  Writes                                                                   */
/* ========================================================================= */

/* For the code that both SQL backends share */
static int pg_run(ForgoAuthStore *st, const char *sql, int n,
                  const char *const *params, SqlRow row, void *arg) {
  PgStore *pg = (PgStore *)st;
  pg_ensure_connection(pg);
  PGresult *res = pg_exec(pg, sql, n, params);
  int rows = -1;
  if (PQresultStatus(res) == PGRES_COMMAND_OK) {
    rows = atoi(PQcmdTuples(res));
  } else if (PQresultStatus(res) == PGRES_TUPLES_OK) {
    rows = PQntuples(res);
    for (int i = 0; row && i < rows; i++) {
      const char *cols[SQL_COLUMNS];
      for (int c = 0; c < PQnfields(res) && c < SQL_COLUMNS; c++)
        cols[c] = PQgetvalue(res, i, c);
      row(arg, cols);
    }
  }
  PQclear(res);
  return rows;
}

/* Run a statement that writes: 0 if it changed a row, else -1. */
static int run_write(PgStore *pg, const char *sql, int n,
                     const char *const *params) {
  pg_ensure_connection(pg);
  PGresult *res = pg_exec(pg, sql, n, params);
  int changed =
      PQresultStatus(res) == PGRES_COMMAND_OK && atoi(PQcmdTuples(res)) > 0;
  PQclear(res);
  return changed ? 0 : -1;
}

/* The same for all rows with one value: how many it changed, or -1. */
static int run_count(PgStore *pg, const char *sql, const char *value) {
  pg_ensure_connection(pg);
  PGresult *res = pg_exec(pg, sql, 1, &value);
  int n = PQresultStatus(res) == PGRES_COMMAND_OK ? atoi(PQcmdTuples(res)) : -1;
  PQclear(res);
  return n;
}

static int pg_begin(ForgoAuthStore *st) {
  pg_ensure_connection((PgStore *)st);
  return pg_command((PgStore *)st, "BEGIN");
}

static int pg_lock(ForgoAuthStore *st, SqlLock what, const char *id,
                   int shared) {
  PgStore *pg = (PgStore *)st;
  char sql[96];
  snprintf(sql, sizeof(sql),
           "SELECT pg_advisory_xact_lock%s(hashtextextended($1, %d))",
           shared ? "_shared" : "", (int)what);
  PGresult *res = pg_exec(pg, sql, 1, &id);
  int ok = PQresultStatus(res) == PGRES_TUPLES_OK;
  PQclear(res);
  return ok ? 0 : -1;
}

static int pg_commit(ForgoAuthStore *st) {
  return pg_command((PgStore *)st, "COMMIT");
}

static void pg_rollback(ForgoAuthStore *st) {
  pg_command((PgStore *)st, "ROLLBACK");
}

static int pg_add_auth_code(ForgoAuthStore *st,
                            const ForgoAuthStoreAuthCode *a) {
  PgStore *pg = (PgStore *)st;
  char expires_at[24];
  snprintf(expires_at, sizeof(expires_at), "%lld", (long long)a->expires_at);
  char used[24];
  snprintf(used, sizeof(used), "%lld", (long long)a->used);
  const char *params[] = {a->code,           a->client_id, a->redirect_uri,
                          a->code_challenge, a->scope,     a->user_id,
                          expires_at,        used,         a->nonce};
  return run_write(
      pg,
      "INSERT INTO auth_codes (code, client_id, redirect_uri, code_challenge,"
      " scope, user_id, expires_at, used, nonce)"
      " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
      9, params);
}

static int pg_add_device_code(ForgoAuthStore *st,
                              const ForgoAuthStoreDeviceCode *d) {
  PgStore *pg = (PgStore *)st;
  char expires_at[24];
  snprintf(expires_at, sizeof(expires_at), "%lld", (long long)d->expires_at);
  char last_poll[24];
  snprintf(last_poll, sizeof(last_poll), "%lld", (long long)d->last_poll);
  char authorized[24];
  snprintf(authorized, sizeof(authorized), "%lld", (long long)d->authorized);
  const char *params[] = {d->device_code, d->user_code, d->client_id,
                          d->scope,       d->user_id,   expires_at,
                          last_poll,      authorized};
  return run_write(
      pg,
      "INSERT INTO device_codes (device_code, user_code, client_id, scope,"
      " user_id, expires_at, last_poll, authorized)"
      " VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
      8, params);
}

static int pg_set_device_poll(ForgoAuthStore *st, const char *dc, time_t when) {
  PgStore *pg = (PgStore *)st;
  char num1[24];
  snprintf(num1, sizeof(num1), "%lld", (long long)(when));
  const char *params[] = {num1, dc};
  return run_write(
      pg, "UPDATE device_codes SET last_poll=$1::bigint WHERE device_code=$2",
      2, params);
}

static int pg_deny_device_code(ForgoAuthStore *st, const char *uc) {
  PgStore *pg = (PgStore *)st;
  const char *params[] = {uc};
  return run_write(pg,
                   "UPDATE device_codes SET authorized=-1 WHERE user_code=$1 "
                   "AND authorized=0",
                   1, params);
}

static int pg_add_session(ForgoAuthStore *st, const ForgoAuthStoreSession *s) {
  PgStore *pg = (PgStore *)st;
  char created_at[24];
  snprintf(created_at, sizeof(created_at), "%lld", (long long)s->created_at);
  char expires_at[24];
  snprintf(expires_at, sizeof(expires_at), "%lld", (long long)s->expires_at);
  char revoked[24];
  snprintf(revoked, sizeof(revoked), "%lld", (long long)s->revoked);
  const char *params[] = {s->session_id,    s->client_id, s->user_id, s->scope,
                          s->refresh_token, created_at,   expires_at, revoked};
  return run_write(
      pg,
      "INSERT INTO sessions (session_id, client_id, user_id, scope,"
      " refresh_token, created_at, expires_at, revoked)"
      " VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
      8, params);
}

static int pg_add_user(ForgoAuthStore *st, const ForgoAuthStoreUser *u) {
  PgStore *pg = (PgStore *)st;
  char has_email[24];
  snprintf(has_email, sizeof(has_email), "%lld", (long long)u->has_email);
  char email_hash[65];
  to_hex(u->email_hash, 32, email_hash);
  email_hash[64] = '\0';
  char email_enc[FORGO_AUTH_STORE_MAX_ENCRYPTED * 2 + 1];
  to_hex(u->email_enc, u->email_enc_len, email_enc);
  email_enc[u->email_enc_len * 2] = '\0';
  char email_nonce[25];
  to_hex(u->email_nonce, 12, email_nonce);
  email_nonce[24] = '\0';
  char email_tag[33];
  to_hex(u->email_tag, 16, email_tag);
  email_tag[32] = '\0';
  char email_verified[24];
  snprintf(email_verified, sizeof(email_verified), "%lld",
           (long long)u->email_verified);
  char totp_secret_enc[FORGO_AUTH_STORE_MAX_ENCRYPTED * 2 + 1];
  to_hex(u->totp_secret_enc, u->totp_secret_enc_len, totp_secret_enc);
  totp_secret_enc[u->totp_secret_enc_len * 2] = '\0';
  char totp_nonce[25];
  to_hex(u->totp_nonce, 12, totp_nonce);
  totp_nonce[24] = '\0';
  char totp_tag[33];
  to_hex(u->totp_tag, 16, totp_tag);
  totp_tag[32] = '\0';
  char totp_last_step[24];
  snprintf(totp_last_step, sizeof(totp_last_step), "%lld",
           (long long)u->totp_last_step);
  char recovery_codes_enc[FORGO_AUTH_STORE_MAX_ENCRYPTED * 2 + 1];
  to_hex(u->recovery_codes_enc, u->recovery_codes_enc_len, recovery_codes_enc);
  recovery_codes_enc[u->recovery_codes_enc_len * 2] = '\0';
  char recovery_nonce[25];
  to_hex(u->recovery_nonce, 12, recovery_nonce);
  recovery_nonce[24] = '\0';
  char recovery_tag[33];
  to_hex(u->recovery_tag, 16, recovery_tag);
  recovery_tag[32] = '\0';
  char recovery_used_mask[24];
  snprintf(recovery_used_mask, sizeof(recovery_used_mask), "%lld",
           (long long)u->recovery_used_mask);
  char status[24];
  snprintf(status, sizeof(status), "%lld", (long long)u->status);
  char created_at[24];
  snprintf(created_at, sizeof(created_at), "%lld", (long long)u->created_at);
  char expires_at[24];
  snprintf(expires_at, sizeof(expires_at), "%lld", (long long)u->expires_at);
  const char *params[] = {u->user_id,      u->username,        u->display_name,
                          has_email,       email_hash,         email_enc,
                          email_nonce,     email_tag,          email_verified,
                          totp_secret_enc, totp_nonce,         totp_tag,
                          totp_last_step,  recovery_codes_enc, recovery_nonce,
                          recovery_tag,    recovery_used_mask, status,
                          created_at,      expires_at};
  return run_write(
      pg,
      "INSERT INTO users (user_id, username, display_name, has_email,"
      " email_hash, email_enc, email_nonce, email_tag, email_verified,"
      " totp_secret_enc, totp_nonce, totp_tag, totp_last_step,"
      " recovery_codes_enc, recovery_nonce, recovery_tag, recovery_used_mask,"
      " status, created_at, expires_at)"
      " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,"
      " $15, $16, $17, $18, $19, $20)",
      20, params);
}

static int pg_set_user_display_name(ForgoAuthStore *st, const char *user_id,
                                    const char *display_name) {
  PgStore *pg = (PgStore *)st;
  const char *params[] = {display_name, user_id};
  return run_write(pg, "UPDATE users SET display_name=$1 WHERE user_id=$2", 2,
                   params);
}

static int pg_set_user_username(ForgoAuthStore *st, const char *user_id,
                                const char *username) {
  PgStore *pg = (PgStore *)st;
  const char *params[] = {username, user_id};
  return run_write(pg, "UPDATE users SET username=$1 WHERE user_id=$2", 2,
                   params);
}

static int pg_set_user_status(ForgoAuthStore *st, const char *user_id, int from,
                              int to) {
  PgStore *pg = (PgStore *)st;
  char num1[24];
  snprintf(num1, sizeof(num1), "%lld", (long long)to);
  char num3[24];
  snprintf(num3, sizeof(num3), "%lld", (long long)from);
  const char *params[] = {num1, user_id, num3};
  return run_write(pg,
                   "UPDATE users SET status=$1::integer WHERE user_id=$2 AND "
                   "($3::integer=-1 OR status=$3::integer)",
                   3, params);
}

static int pg_set_user_email(ForgoAuthStore *st, const ForgoAuthStoreUser *u) {
  PgStore *pg = (PgStore *)st;
  const char *has_email = u->has_email ? "1" : "0";
  char email_hash[65];
  to_hex(u->email_hash, 32, email_hash);
  email_hash[64] = '\0';
  char email_enc[FORGO_AUTH_STORE_MAX_ENCRYPTED * 2 + 1];
  to_hex(u->email_enc, u->email_enc_len, email_enc);
  email_enc[u->email_enc_len * 2] = '\0';
  char email_nonce[25];
  to_hex(u->email_nonce, 12, email_nonce);
  email_nonce[24] = '\0';
  char email_tag[33];
  to_hex(u->email_tag, 16, email_tag);
  email_tag[32] = '\0';
  const char *email_verified = u->email_verified ? "1" : "0";
  const char *params[] = {has_email, email_hash,     email_enc, email_nonce,
                          email_tag, email_verified, u->user_id};
  return run_write(
      pg,
      "UPDATE users SET has_email=$1, email_hash=$2, email_enc=$3, "
      "email_nonce=$4, email_tag=$5, email_verified=$6 WHERE user_id=$7",
      7, params);
}

static int pg_set_email_verified(ForgoAuthStore *st, const char *user_id,
                                 const uint8_t *email_hash, int verified) {
  PgStore *pg = (PgStore *)st;
  char hash[65] = {0};
  if (email_hash)
    to_hex(email_hash, 32, hash);
  const char *params[] = {verified ? "1" : "0", user_id,
                          email_hash ? hash : NULL};
  return run_write(pg,
                   "UPDATE users SET email_verified=$1 WHERE user_id=$2"
                   " AND ($3::text IS NULL OR email_hash=$3)",
                   3, params);
}

static int pg_set_user_totp(ForgoAuthStore *st, const ForgoAuthStoreUser *u) {
  PgStore *pg = (PgStore *)st;
  char totp_secret_enc[FORGO_AUTH_STORE_MAX_ENCRYPTED * 2 + 1];
  to_hex(u->totp_secret_enc, u->totp_secret_enc_len, totp_secret_enc);
  totp_secret_enc[u->totp_secret_enc_len * 2] = '\0';
  char totp_nonce[25];
  to_hex(u->totp_nonce, 12, totp_nonce);
  totp_nonce[24] = '\0';
  char totp_tag[33];
  to_hex(u->totp_tag, 16, totp_tag);
  totp_tag[32] = '\0';
  char recovery_codes_enc[FORGO_AUTH_STORE_MAX_ENCRYPTED * 2 + 1];
  to_hex(u->recovery_codes_enc, u->recovery_codes_enc_len, recovery_codes_enc);
  recovery_codes_enc[u->recovery_codes_enc_len * 2] = '\0';
  char recovery_nonce[25];
  to_hex(u->recovery_nonce, 12, recovery_nonce);
  recovery_nonce[24] = '\0';
  char recovery_tag[33];
  to_hex(u->recovery_tag, 16, recovery_tag);
  recovery_tag[32] = '\0';
  char step[24];
  snprintf(step, sizeof(step), "%llu", (unsigned long long)u->totp_last_step);
  const char *params[] = {
      totp_secret_enc, totp_nonce,   totp_tag,   recovery_codes_enc,
      recovery_nonce,  recovery_tag, u->user_id, step};
  return run_write(pg,
                   "UPDATE users SET totp_secret_enc=$1, totp_nonce=$2, "
                   "totp_tag=$3, recovery_codes_enc=$4, recovery_nonce=$5, "
                   "recovery_tag=$6, recovery_used_mask=0, "
                   "totp_last_step=GREATEST(totp_last_step, $8), "
                   "status=CASE WHEN status IN (3, 4) THEN 1 ELSE status END"
                   " WHERE user_id=$7",
                   8, params);
}

static int pg_add_user_session(ForgoAuthStore *st,
                               const ForgoAuthStoreUserSession *us) {
  PgStore *pg = (PgStore *)st;
  char created_at[24];
  snprintf(created_at, sizeof(created_at), "%lld", (long long)us->created_at);
  char expires_at[24];
  snprintf(expires_at, sizeof(expires_at), "%lld", (long long)us->expires_at);
  const char *params[] = {us->session_id, us->user_id,         us->auth_method,
                          us->ip,         us->user_agent,      created_at,
                          expires_at,     us->pending_totp_hex};
  return run_write(
      pg,
      "INSERT INTO user_sessions (session_id, user_id, auth_method, ip,"
      " user_agent, created_at, expires_at, pending_totp_hex)"
      " VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
      8, params);
}

static int pg_set_session_totp(ForgoAuthStore *st, const char *session_id,
                               const char *pending_totp_hex) {
  PgStore *pg = (PgStore *)st;
  const char *params[] = {pending_totp_hex, session_id};
  return run_write(
      pg, "UPDATE user_sessions SET pending_totp_hex=$1 WHERE session_id=$2", 2,
      params);
}

/* ---- Email code operations ---- */

static int pg_add_email_code(ForgoAuthStore *st,
                             const ForgoAuthStoreEmailCode *c,
                             time_t renew_until) {
  PgStore *pg = (PgStore *)st;
  char now[24];
  snprintf(now, sizeof(now), "%lld", (long long)time(NULL));
  run_count(pg, "DELETE FROM email_codes WHERE expires_at<$1", now);
  char expires[24];
  snprintf(expires, sizeof(expires), "%lld", (long long)(c->expires_at));
  char renew[24];
  snprintf(renew, sizeof(renew), "%lld", (long long)(renew_until));
  const char *params[] = {c->user_id, c->purpose, c->nonce, expires, renew};
  return run_write(pg,
                   "INSERT INTO email_codes (user_id, purpose, nonce, "
                   "expires_at) VALUES ($1, $2, $3, $4) ON CONFLICT (user_id, "
                   "purpose) DO UPDATE SET nonce=excluded.nonce, "
                   "used=0, sent_at=0, expires_at=excluded.expires_at WHERE "
                   "email_codes.used=1 OR email_codes.expires_at<=$5",
                   5, params);
}

static const ForgoAuthStoreEmailCode *pg_find_email_code(ForgoAuthStore *st,
                                                         const char *user_id,
                                                         const char *purpose) {
  PgStore *pg = (PgStore *)st;
  static ForgoAuthStoreEmailCode c;
  pg_ensure_connection(pg);
  const char *params[] = {user_id, purpose};
  PGresult *res = pg_exec(pg,
                          "SELECT nonce, 0, used, sent_at, expires_at FROM "
                          "email_codes WHERE user_id=$1 AND purpose=$2",
                          2, params);
  int found = PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) == 1;
  if (found) {
    memset(&c, 0, sizeof(c));
    snprintf(c.user_id, sizeof(c.user_id), "%s", user_id);
    snprintf(c.purpose, sizeof(c.purpose), "%s", purpose);
    snprintf(c.nonce, sizeof(c.nonce), "%s", PQgetvalue(res, 0, 0));
    c.used = atoi(PQgetvalue(res, 0, 2));
    c.sent_at = (time_t)atoll(PQgetvalue(res, 0, 3));
    c.expires_at = (time_t)atoll(PQgetvalue(res, 0, 4));
  }
  PQclear(res);
  return found ? &c : NULL;
}

static int pg_take_email_send(ForgoAuthStore *st, const char *user_id,
                              const char *purpose, time_t now, int gap) {
  PgStore *pg = (PgStore *)st;
  char when[24];
  snprintf(when, sizeof(when), "%lld", (long long)(now));
  char before[24];
  snprintf(before, sizeof(before), "%lld", (long long)(now - gap));
  const char *params[] = {when, user_id, purpose, before};
  return run_write(pg,
                   "UPDATE email_codes SET sent_at=$1 WHERE user_id=$2 AND "
                   "purpose=$3 AND sent_at<=$4",
                   4, params);
}

static int pg_use_email_code(ForgoAuthStore *st, const char *user_id,
                             const char *purpose, const char *nonce) {
  PgStore *pg = (PgStore *)st;
  const char *params[] = {user_id, purpose, nonce};
  return run_write(pg,
                   "UPDATE email_codes SET used=1 WHERE user_id=$1 AND "
                   "purpose=$2 AND nonce=$3 AND used=0",
                   3, params);
}

static int pg_add_audit_event(ForgoAuthStore *st,
                              const ForgoAuthStoreAuditEvent *ae) {
  PgStore *pg = (PgStore *)st;
  char timestamp[24];
  snprintf(timestamp, sizeof(timestamp), "%lld",
           (long long)(ae->timestamp ? ae->timestamp : time(NULL)));
  char severity[24];
  snprintf(severity, sizeof(severity), "%lld", (long long)ae->severity);
  const char *params[] = {timestamp,      ae->event,     ae->actor_id,
                          ae->actor_type, ae->target_id, ae->ip,
                          ae->detail,     severity};
  return run_write(
      pg,
      "INSERT INTO audit_events (timestamp, event, actor_id, actor_type,"
      " target_id, ip, detail, severity)"
      " VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
      8, params);
}

/* ========================================================================= */
/*  Auth code operations                                                     */
/* ========================================================================= */

static const ForgoAuthStoreAuthCode *pg_find_auth_code(ForgoAuthStore *st,
                                                       const char *code) {
  PgStore *pg = (PgStore *)st;
  pg_ensure_connection(pg);

  const char *params[1] = {code};
  PGresult *res =
      pg_exec(pg,
              "SELECT code, client_id, redirect_uri, code_challenge, scope, "
              "expires_at, used, user_id, nonce FROM auth_codes WHERE code=$1",
              1, params);

  if (PQresultStatus(res) != PGRES_TUPLES_OK || PQntuples(res) == 0) {
    PQclear(res);
    return NULL;
  }

  ForgoAuthStoreAuthCode *a = &pg->result_auth_code;
  memset(a, 0, sizeof(*a));
  snprintf(a->code, sizeof(a->code), "%s", PQgetvalue(res, 0, 0));
  snprintf(a->client_id, sizeof(a->client_id), "%s", PQgetvalue(res, 0, 1));
  snprintf(a->redirect_uri, sizeof(a->redirect_uri), "%s",
           PQgetvalue(res, 0, 2));
  snprintf(a->code_challenge, sizeof(a->code_challenge), "%s",
           PQgetvalue(res, 0, 3));
  snprintf(a->scope, sizeof(a->scope), "%s", PQgetvalue(res, 0, 4));
  a->expires_at = (time_t)atoll(PQgetvalue(res, 0, 5));
  a->used = atoi(PQgetvalue(res, 0, 6));
  snprintf(a->user_id, sizeof(a->user_id), "%s", PQgetvalue(res, 0, 7));
  snprintf(a->nonce, sizeof(a->nonce), "%s", PQgetvalue(res, 0, 8));
  a->occupied = 1;

  PQclear(res);
  return a;
}

/* ========================================================================= */
/*  Device code operations                                                   */
/* ========================================================================= */

static const ForgoAuthStoreDeviceCode *pg_find_device_code(ForgoAuthStore *st,
                                                           const char *dc) {
  PgStore *pg = (PgStore *)st;
  pg_ensure_connection(pg);

  const char *params[1] = {dc};
  PGresult *res =
      pg_exec(pg,
              "SELECT device_code, user_code, client_id, scope, user_id, "
              "expires_at, last_poll, authorized FROM device_codes WHERE "
              "device_code=$1",
              1, params);

  if (PQresultStatus(res) != PGRES_TUPLES_OK || PQntuples(res) == 0) {
    PQclear(res);
    return NULL;
  }

  ForgoAuthStoreDeviceCode *d = &pg->result_device_code;
  memset(d, 0, sizeof(*d));
  snprintf(d->device_code, sizeof(d->device_code), "%s", PQgetvalue(res, 0, 0));
  snprintf(d->user_code, sizeof(d->user_code), "%s", PQgetvalue(res, 0, 1));
  snprintf(d->client_id, sizeof(d->client_id), "%s", PQgetvalue(res, 0, 2));
  snprintf(d->scope, sizeof(d->scope), "%s", PQgetvalue(res, 0, 3));
  snprintf(d->user_id, sizeof(d->user_id), "%s", PQgetvalue(res, 0, 4));
  d->expires_at = (time_t)atoll(PQgetvalue(res, 0, 5));
  d->last_poll = (time_t)atoll(PQgetvalue(res, 0, 6));
  d->authorized = atoi(PQgetvalue(res, 0, 7));
  d->occupied = 1;

  PQclear(res);
  return d;
}

static const ForgoAuthStoreDeviceCode *
pg_find_device_by_user_code(ForgoAuthStore *st, const char *uc) {
  PgStore *pg = (PgStore *)st;
  pg_ensure_connection(pg);

  const char *params[1] = {uc};
  PGresult *res = pg_exec(
      pg,
      "SELECT device_code, user_code, client_id, scope, user_id, "
      "expires_at, last_poll, authorized FROM device_codes WHERE user_code=$1",
      1, params);

  if (PQresultStatus(res) != PGRES_TUPLES_OK || PQntuples(res) == 0) {
    PQclear(res);
    return NULL;
  }

  ForgoAuthStoreDeviceCode *d = &pg->result_device_code;
  memset(d, 0, sizeof(*d));
  snprintf(d->device_code, sizeof(d->device_code), "%s", PQgetvalue(res, 0, 0));
  snprintf(d->user_code, sizeof(d->user_code), "%s", PQgetvalue(res, 0, 1));
  snprintf(d->client_id, sizeof(d->client_id), "%s", PQgetvalue(res, 0, 2));
  snprintf(d->scope, sizeof(d->scope), "%s", PQgetvalue(res, 0, 3));
  snprintf(d->user_id, sizeof(d->user_id), "%s", PQgetvalue(res, 0, 4));
  d->expires_at = (time_t)atoll(PQgetvalue(res, 0, 5));
  d->last_poll = (time_t)atoll(PQgetvalue(res, 0, 6));
  d->authorized = atoi(PQgetvalue(res, 0, 7));
  d->occupied = 1;

  PQclear(res);
  return d;
}

/* ========================================================================= */
/*  Session operations                                                       */
/* ========================================================================= */

static const ForgoAuthStoreSession *pg_find_session(ForgoAuthStore *st,
                                                    const char *refresh_token) {
  PgStore *pg = (PgStore *)st;
  pg_ensure_connection(pg);

  const char *params[1] = {refresh_token};
  PGresult *res = pg_exec(
      pg,
      "SELECT session_id, client_id, user_id, scope, refresh_token, "
      "created_at, expires_at, revoked FROM sessions WHERE refresh_token=$1",
      1, params);

  if (PQresultStatus(res) != PGRES_TUPLES_OK || PQntuples(res) == 0) {
    PQclear(res);
    return NULL;
  }

  ForgoAuthStoreSession *s = &pg->result_session;
  memset(s, 0, sizeof(*s));
  snprintf(s->session_id, sizeof(s->session_id), "%s", PQgetvalue(res, 0, 0));
  snprintf(s->client_id, sizeof(s->client_id), "%s", PQgetvalue(res, 0, 1));
  snprintf(s->user_id, sizeof(s->user_id), "%s", PQgetvalue(res, 0, 2));
  snprintf(s->scope, sizeof(s->scope), "%s", PQgetvalue(res, 0, 3));
  snprintf(s->refresh_token, sizeof(s->refresh_token), "%s",
           PQgetvalue(res, 0, 4));
  s->created_at = (time_t)atoll(PQgetvalue(res, 0, 5));
  s->expires_at = (time_t)atoll(PQgetvalue(res, 0, 6));
  s->revoked = atoi(PQgetvalue(res, 0, 7));
  s->occupied = 1;

  PQclear(res);
  return s;
}

static int pg_revoke_session(ForgoAuthStore *st, const char *refresh_token) {
  PgStore *pg = (PgStore *)st;
  pg_ensure_connection(pg);

  const char *params[1] = {refresh_token};
  PGresult *res = pg_exec(
      pg, "UPDATE sessions SET revoked=1 WHERE refresh_token=$1", 1, params);

  int affected = atoi(PQcmdTuples(res));
  PQclear(res);
  return (affected == 0) ? -1 : 0;
}

/* ========================================================================= */
/*  Token revocation operations                                              */
/* ========================================================================= */

static int pg_add_revoked_token(ForgoAuthStore *st, const char *jti,
                                time_t expires_at) {
  PgStore *pg = (PgStore *)st;
  pg_ensure_connection(pg);

  char exp_str[32];
  snprintf(exp_str, sizeof(exp_str), "%lld", (long long)expires_at);

  const char *params[2] = {jti, exp_str};
  PGresult *res = pg_exec(
      pg, "INSERT INTO revoked_tokens (jti, expires_at) VALUES ($1, $2)", 2,
      params);

  int ok = (PQresultStatus(res) == PGRES_COMMAND_OK);
  PQclear(res);
  return ok ? 0 : -1;
}

static int pg_is_token_revoked(ForgoAuthStore *st, const char *jti) {
  PgStore *pg = (PgStore *)st;
  pg_ensure_connection(pg);

  const char *params[1] = {jti};
  PGresult *res =
      pg_exec(pg, "SELECT 1 FROM revoked_tokens WHERE jti=$1", 1, params);

  int revoked =
      PQresultStatus(res) != PGRES_TUPLES_OK ? -1 : PQntuples(res) > 0;
  PQclear(res);
  return revoked;
}

/* ========================================================================= */
/*  Helper: load a user row from PGresult                                    */
/* ========================================================================= */

/* ========================================================================= */
/*  User operations                                                          */
/* ========================================================================= */

static int pg_next_user_id(ForgoAuthStore *st, const char *after, char *out,
                           size_t cap) {
  PgStore *pg = (PgStore *)st;
  pg_ensure_connection(pg);
  out[0] = '\0';
  PGresult *res = pg_exec(
      pg, "SELECT user_id FROM users WHERE user_id>$1 ORDER BY user_id LIMIT 1",
      1, &after);
  int n = PQresultStatus(res) == PGRES_TUPLES_OK ? PQntuples(res) : -1;
  if (n == 1)
    snprintf(out, cap, "%s", PQgetvalue(res, 0, 0));
  PQclear(res);
  return n;
}

static int pg_reseal_user(ForgoAuthStore *st, const ForgoAuthStoreUser *before,
                          const ForgoAuthStoreUser *now) {
  PgStore *pg = (PgStore *)st;
  const struct {
    const uint8_t *data;
    size_t len;
  } blobs[13] = {{now->email_hash, 32},
                 {now->email_enc, now->email_enc_len},
                 {now->email_nonce, 12},
                 {now->email_tag, 16},
                 {now->totp_secret_enc, now->totp_secret_enc_len},
                 {now->totp_nonce, 12},
                 {now->totp_tag, 16},
                 {now->recovery_codes_enc, now->recovery_codes_enc_len},
                 {now->recovery_nonce, 12},
                 {now->recovery_tag, 16},
                 {before->email_nonce, 12},
                 {before->totp_nonce, 12},
                 {before->recovery_nonce, 12}};
  char hex[13][FORGO_AUTH_STORE_MAX_ENCRYPTED * 2 + 1];
  const char *params[14];
  for (int i = 0; i < 13; i++) {
    to_hex(blobs[i].data, blobs[i].len, hex[i]);
    hex[i][blobs[i].len * 2] = '\0';
    params[i] = hex[i];
  }
  params[13] = before->user_id;
#define ZERO "'000000000000000000000000'"
  return run_write(
      pg,
      "UPDATE users SET email_hash=$1, email_enc=$2, email_nonce=$3,"
      " email_tag=$4, totp_secret_enc=$5, totp_nonce=$6, totp_tag=$7,"
      " recovery_codes_enc=$8, recovery_nonce=$9, recovery_tag=$10"
      " WHERE user_id=$14 AND COALESCE(NULLIF(email_nonce, ''), " ZERO ")=$11"
      " AND COALESCE(NULLIF(totp_nonce, ''), " ZERO ")=$12"
      " AND COALESCE(NULLIF(recovery_nonce, ''), " ZERO ")=$13",
      14, params);
#undef ZERO
}

/* ========================================================================= */
/*  User session operations                                                  */
/* ========================================================================= */

static const ForgoAuthStoreUserSession *pg_find_user_session(ForgoAuthStore *st,
                                                             const char *sid) {
  PgStore *pg = (PgStore *)st;
  pg_ensure_connection(pg);

  const char *params[1] = {sid};
  PGresult *res =
      pg_exec(pg,
              "SELECT session_id, user_id, auth_method, created_at, expires_at,"
              " ip, user_agent, pending_totp_hex"
              " FROM user_sessions WHERE session_id=$1",
              1, params);

  if (PQresultStatus(res) != PGRES_TUPLES_OK || PQntuples(res) == 0) {
    PQclear(res);
    return NULL;
  }

  ForgoAuthStoreUserSession *us = &pg->result_user_session;
  memset(us, 0, sizeof(*us));
  snprintf(us->session_id, sizeof(us->session_id), "%s", PQgetvalue(res, 0, 0));
  snprintf(us->user_id, sizeof(us->user_id), "%s", PQgetvalue(res, 0, 1));
  snprintf(us->auth_method, sizeof(us->auth_method), "%s",
           PQgetvalue(res, 0, 2));
  us->created_at = (time_t)atoll(PQgetvalue(res, 0, 3));
  us->expires_at = (time_t)atoll(PQgetvalue(res, 0, 4));
  snprintf(us->ip, sizeof(us->ip), "%s", PQgetvalue(res, 0, 5));
  snprintf(us->user_agent, sizeof(us->user_agent), "%s", PQgetvalue(res, 0, 6));
  snprintf(us->pending_totp_hex, sizeof(us->pending_totp_hex), "%s",
           PQgetvalue(res, 0, 7));
  us->occupied = 1;

  PQclear(res);
  return us;
}

static int pg_revoke_user_session(ForgoAuthStore *st, const char *sid) {
  PgStore *pg = (PgStore *)st;
  pg_ensure_connection(pg);

  const char *params[1] = {sid};
  PGresult *res =
      pg_exec(pg, "DELETE FROM user_sessions WHERE session_id=$1", 1, params);

  int affected = atoi(PQcmdTuples(res));
  PQclear(res);
  return (affected == 0) ? -1 : 0;
}

static int pg_revoke_user_sessions_for_user(ForgoAuthStore *st,
                                            const char *user_id) {
  return run_count((PgStore *)st, "DELETE FROM user_sessions WHERE user_id=$1",
                   user_id);
}

/* ========================================================================= */
/*  Invite operations                                                        */
/* ========================================================================= */

/* ========================================================================= */
/*  Reserved username operations                                             */
/* ========================================================================= */

/* ========================================================================= */
/*  Blocked username operations                                              */
/* ========================================================================= */

/* ========================================================================= */
/*  Audit event operations                                                   */
/* ========================================================================= */

/* ========================================================================= */
/*  Lifecycle                                                                */
/* ========================================================================= */

static void pg_disconnect(ForgoAuthStore *st) {
  PgStore *pg = (PgStore *)st;
  PQfinish(pg->conn);
  pg->conn = NULL;
}

static int pg_connect(ForgoAuthStore *st) {
  PgStore *pg = (PgStore *)st;
  if (!pg->conn)
    pg_open(pg);
  return PQstatus(pg->conn) == CONNECTION_OK ? 0 : -1;
}

static void pg_destroy(ForgoAuthStore *st) {
  PgStore *pg = (PgStore *)st;
  PQfinish(pg->conn);
  free(pg);
}

/* ========================================================================= */
/*  Vtable                                                                   */
/* ========================================================================= */

static const ForgoAuthStoreOps pg_ops = {
    .find_client = sql_find_client,
    .put_client = sql_put_client,
    .remove_client = sql_remove_client,
    .list_clients = sql_list_clients,
    .find_auth_code = pg_find_auth_code,
    .add_auth_code = pg_add_auth_code,
    .consume_auth_code = sql_consume_auth_code,
    .find_device_code = pg_find_device_code,
    .find_device_by_user_code = pg_find_device_by_user_code,
    .add_device_code = pg_add_device_code,
    .set_device_poll = pg_set_device_poll,
    .approve_device_code = sql_approve_device_code,
    .deny_device_code = pg_deny_device_code,
    .consume_device_code = sql_consume_device_code,
    .find_session = pg_find_session,
    .add_session = pg_add_session,
    .consume_session = sql_consume_session,
    .revoke_session_family = sql_revoke_session_family,
    .revoke_sessions_for_user = sql_revoke_sessions_for_user,
    .is_family_active = sql_is_family_active,
    .revoke_session = pg_revoke_session,
    .add_revoked_token = pg_add_revoked_token,
    .is_token_revoked = pg_is_token_revoked,
    .find_user = sql_find_user,
    .find_user_by_username = sql_find_user_by_username,
    .find_user_by_email_hash = sql_find_user_by_email_hash,
    .add_user = pg_add_user,
    .set_user_display_name = pg_set_user_display_name,
    .set_user_username = pg_set_user_username,
    .set_user_status = pg_set_user_status,
    .set_user_email = pg_set_user_email,
    .set_email_verified = pg_set_email_verified,
    .set_user_totp = pg_set_user_totp,
    .next_user_id = pg_next_user_id,
    .reseal_user = pg_reseal_user,
    .get_setting = sql_get_setting,
    .set_setting = sql_set_setting,
    .next_setting = sql_next_setting,
    .count_login_failure = sql_count_login_failure,
    .is_login_locked = sql_is_login_locked,
    .clear_login_failures = sql_clear_login_failures,
    .use_totp_step = sql_use_totp_step,
    .use_recovery_code = sql_use_recovery_code,
    .list_users = sql_list_users,
    .remove_user = sql_remove_user,
    .find_user_session = pg_find_user_session,
    .add_user_session = pg_add_user_session,
    .set_session_totp = pg_set_session_totp,
    .revoke_user_session = pg_revoke_user_session,
    .revoke_user_sessions_for_user = pg_revoke_user_sessions_for_user,
    .list_user_sessions = sql_list_user_sessions,
    .find_invite = sql_find_invite,
    .add_invite = sql_add_invite,
    .redeem_invite = sql_redeem_invite,
    .add_email_code = pg_add_email_code,
    .find_email_code = pg_find_email_code,
    .take_email_send = pg_take_email_send,
    .use_email_code = pg_use_email_code,
    .list_invites = sql_list_invites,
    .remove_invite = sql_remove_invite,
    .find_reserved_username = sql_find_reserved_username,
    .add_reserved_username = sql_add_reserved_username,
    .remove_reserved_username = sql_remove_reserved_username,
    .list_reserved_usernames = sql_list_reserved_usernames,
    .find_blocked_username = sql_find_blocked_username,
    .add_blocked_username = sql_add_blocked_username,
    .remove_blocked_username = sql_remove_blocked_username,
    .list_blocked_usernames = sql_list_blocked_usernames,
    .add_audit_event = pg_add_audit_event,
    .list_audit_events = sql_list_audit_events,
    .count_audit_events = sql_count_audit_events,
    .audit_event_seq = sql_audit_event_seq,
    .find_domain = sql_find_domain,
    .put_domain = sql_put_domain,
    .list_domains = sql_list_domains,
    .remove_domain = sql_remove_domain,
    .add_user_role = sql_add_user_role,
    .remove_user_role = sql_remove_user_role,
    .list_user_roles = sql_list_user_roles,
    .list_users_q = sql_list_users_q,
    .list_clients_q = sql_list_clients_q,
    .list_domains_q = sql_list_domains_q,
    .list_invites_q = sql_list_invites_q,
    .list_reserved_usernames_q = sql_list_reserved_usernames_q,
    .list_blocked_usernames_q = sql_list_blocked_usernames_q,
    .list_user_sessions_q = sql_list_user_sessions_q,
    .list_audit_events_q = sql_list_audit_events_q,
    .purge = sql_purge,
    .disconnect = pg_disconnect,
    .connect = pg_connect,
    .destroy = pg_destroy,
};

/* ========================================================================= */
/*  The schema of this version                                               */
/* ========================================================================= */

/* Which schema this version makes. It is kept in the settings: a start with the
   same one changes nothing, and so waits for nobody and stops nobody. */
static void schema_id(char out[32]) {
  uint64_t h = 14695981039346656037u; /* FNV-1a */
  for (const char *const *part =
           (const char *const[]){SCHEMA_SQL, SQL_INDEXES, NULL};
       *part; part++)
    for (const char *p = *part; *p; p++)
      h = (h ^ (unsigned char)*p) * 1099511628211u;
  snprintf(out, 32, "%016llx", (unsigned long long)h);
}

/* 1 if the store has it, 0 if not, or -1 */
static int has_schema(PgStore *pg, const char *id) {
  ForgoAuthStore *st = &pg->shared.base;
  int there = pg_run(st, "SELECT 1 WHERE to_regclass('settings') IS NOT NULL",
                     0, NULL, NULL, NULL);
  char found[32];
  if (there == 1 &&
      (there = sql_get_setting(st, "schema", found, sizeof(found))) == 1)
    return strcmp(found, id) == 0;
  return there;
}

/* In one transaction. Several servers may start at once: the first one that
   gets the lock makes it. */
static int make_schema(PgStore *pg, const char *id) {
  ForgoAuthStore *st = &pg->shared.base;
  const char *params[] = {id};
  if (pg_begin(st) != 0)
    return -1;
  int ok =
      pg_run(st, "SET LOCAL statement_timeout=0", 0, NULL, NULL, NULL) >= 0 &&
      pg_run(st, "SELECT pg_advisory_xact_lock(114514)", 0, NULL, NULL, NULL) >=
          0;
  int done = ok ? has_schema(pg, id) : -1;
  if (done == 0) {
    PGresult *res = pg_simple(pg, SCHEMA_SQL);
    ok = PQresultStatus(res) == PGRES_COMMAND_OK;
    if (!ok)
      fprintf(stderr, "forgo_auth_store_postgres: the schema: %s",
              PQerrorMessage(pg->conn));
    PQclear(res);
    int left = ok ? sql_make_indexes(st) : -1;
    /* With one left to make, the next start tries again */
    ok = left >= 0 &&
         (left > 0 ||
          pg_run(st,
                 "INSERT INTO settings (name, value) VALUES ('schema', $1)"
                 " ON CONFLICT (name) DO UPDATE SET value=excluded.value",
                 1, params, NULL, NULL) == 1);
  }
  if (done >= 0 && ok && pg_commit(st) == 0)
    return 0;
  pg_rollback(st);
  return -1;
}

static int pg_make_schema(PgStore *pg) {
  enum { TRIES = 15 };
  char id[32];
  schema_id(id);
  int rc = has_schema(pg, id);
  pg->patient = 1;
  /* A change needs each table for itself. While a backup runs, say, it can't
     have it, and everybody else waits behind it: so it gives up soon, lets them
     pass, and tries again. */
  for (int i = 0; rc == 0 && i < TRIES; i++) {
    if (make_schema(pg, id) == 0)
      break;
    if (i == TRIES - 1 || PQstatus(pg->conn) != CONNECTION_OK) {
      rc = -1;
      break;
    }
    fprintf(stderr, "forgo: the schema can't be changed now: another try in 3 "
                    "seconds\n");
    sleep(3);
  }
  pg->patient = 0;
  pg->shared.base.failed = 0;
  return rc < 0 ? -1 : 0;
}

/* ========================================================================= */
/*  Constructor                                                              */
/* ========================================================================= */

ForgoAuthStore *forgo_auth_store_postgres_create(const char *connstring) {
  PgStore *pg = calloc(1, sizeof(PgStore));
  if (!pg)
    return NULL;

  if (strlen(connstring) >= sizeof(pg->connstring)) {
    fprintf(stderr, "forgo_auth_store_postgres: the address is too long\n");
    free(pg);
    return NULL;
  }
  snprintf(pg->connstring, sizeof(pg->connstring), "%s", connstring);
  pg_open(pg);
  if (PQstatus(pg->conn) != CONNECTION_OK) {
    PQfinish(pg->conn);
    free(pg);
    return NULL;
  }

  pg->shared.base.ops = &pg_ops;
  pg->shared.run = pg_run;
  pg->shared.begin = pg_begin;
  pg->shared.commit = pg_commit;
  pg->shared.rollback = pg_rollback;
  pg->shared.lock = pg_lock;
  pg->shared.hex_before = "";
  pg->shared.hex_after = "";
  pg->shared.bytes_before = "";
  pg->shared.bytes_after = "";
  pg->shared.hash_to_hex = "secret_hash";
  pg->shared.hex_to_hash = "$1";

  if (pg_make_schema(pg) != 0) {
    PQfinish(pg->conn);
    free(pg);
    return NULL;
  }

  return &pg->shared.base;
}

#endif /* FORGO_POSTGRES */
