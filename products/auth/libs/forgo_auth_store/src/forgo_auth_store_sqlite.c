/*
    forgo_auth_store_sqlite.c
    -------------------------
    SQLite storage backend for the OAuth server.

    Compile with -DFORGO_SQLITE to enable.
*/

#ifdef FORGO_SQLITE

#include "forgo_auth_store_sql.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ========================================================================= */
/*  SQLite Store                                                             */
/* ========================================================================= */

typedef struct {
  SqlStore shared;
  sqlite3 *db;
  char *path;

  /* What find_* returned last, one of each kind */
  ForgoAuthStoreAuthCode result_auth_code;
  ForgoAuthStoreDeviceCode result_device_code;
  ForgoAuthStoreSession result_session;
  ForgoAuthStoreUserSession result_user_session;
} SqliteStore;

/* ---- Calls that notice when the database fails ---- */

static int db_result(SqliteStore *ss, int rc) {
  int kind = rc & 0xff;
  if (kind != SQLITE_OK && kind != SQLITE_ROW && kind != SQLITE_DONE &&
      kind != SQLITE_CONSTRAINT) {
    fprintf(stderr, "forgo_auth_store_sqlite: %s\n", sqlite3_errmsg(ss->db));
    ss->shared.base.failed = 1;
  }
  return rc;
}

static int db_prepare(SqliteStore *ss, const char *sql, sqlite3_stmt **stmt) {
  return db_result(ss, sqlite3_prepare_v2(ss->db, sql, -1, stmt, NULL));
}

static int db_step(SqliteStore *ss, sqlite3_stmt *stmt) {
  return db_result(ss, sqlite3_step(stmt));
}

static int db_exec(SqliteStore *ss, const char *sql) {
  return db_result(ss, sqlite3_exec(ss->db, sql, NULL, NULL, NULL));
}

/* ---- Schema ---- */

#define USER_ROLES_COLUMNS                                                     \
  "("                                                                          \
  "  user_id TEXT NOT NULL,"                                                   \
  "  domain_id TEXT NOT NULL DEFAULT '',"                                      \
  "  role_name TEXT NOT NULL,"                                                 \
  "  assigned_at INTEGER NOT NULL DEFAULT 0,"                                  \
  "  PRIMARY KEY (user_id, domain_id, role_name)"                              \
  ")"

static const char *SCHEMA_SQL =
    "CREATE TABLE IF NOT EXISTS clients ("
    "  client_id TEXT PRIMARY KEY, secret_hash BLOB,"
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
    "  code TEXT PRIMARY KEY, client_id TEXT NOT NULL,"
    "  redirect_uri TEXT NOT NULL DEFAULT '',"
    "  code_challenge TEXT NOT NULL DEFAULT '',"
    "  scope TEXT NOT NULL DEFAULT '',"
    "  user_id TEXT NOT NULL DEFAULT '',"
    "  nonce TEXT NOT NULL DEFAULT '',"
    "  expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS device_codes ("
    "  device_code TEXT PRIMARY KEY, user_code TEXT NOT NULL UNIQUE,"
    "  client_id TEXT NOT NULL, scope TEXT NOT NULL DEFAULT '',"
    "  user_id TEXT NOT NULL DEFAULT '',"
    "  expires_at INTEGER NOT NULL, last_poll INTEGER NOT NULL DEFAULT 0,"
    "  authorized INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS sessions ("
    "  session_id TEXT NOT NULL, client_id TEXT NOT NULL,"
    "  user_id TEXT NOT NULL DEFAULT '',"
    "  scope TEXT NOT NULL DEFAULT '',"
    "  refresh_token TEXT PRIMARY KEY,"
    "  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,"
    "  revoked INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS revoked_tokens ("
    "  jti TEXT PRIMARY KEY, expires_at INTEGER NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS users ("
    "  user_id TEXT PRIMARY KEY,"
    "  username TEXT NOT NULL UNIQUE,"
    "  display_name TEXT NOT NULL DEFAULT '',"
    "  has_email INTEGER NOT NULL DEFAULT 0,"
    "  email_hash BLOB,"
    "  email_enc BLOB,"
    "  email_nonce BLOB,"
    "  email_tag BLOB,"
    "  email_verified INTEGER NOT NULL DEFAULT 0,"
    "  totp_secret_enc BLOB,"
    "  totp_nonce BLOB,"
    "  totp_tag BLOB,"
    "  totp_last_step INTEGER NOT NULL DEFAULT 0,"
    "  recovery_codes_enc BLOB,"
    "  recovery_nonce BLOB,"
    "  recovery_tag BLOB,"
    "  recovery_used_mask INTEGER NOT NULL DEFAULT 0,"
    "  status INTEGER NOT NULL DEFAULT 0,"
    "  created_at INTEGER NOT NULL DEFAULT 0,"
    "  expires_at INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS login_failures ("
    "  user_id TEXT NOT NULL,"
    "  place TEXT NOT NULL,"
    "  attempts INTEGER NOT NULL,"
    "  locks INTEGER NOT NULL,"
    "  locked_until INTEGER NOT NULL,"
    "  last_at INTEGER NOT NULL,"
    "  PRIMARY KEY (user_id, place)"
    ");"
    "CREATE TABLE IF NOT EXISTS user_sessions ("
    "  session_id TEXT PRIMARY KEY,"
    "  user_id TEXT NOT NULL,"
    "  auth_method TEXT NOT NULL DEFAULT '',"
    "  ip TEXT NOT NULL DEFAULT '',"
    "  user_agent TEXT NOT NULL DEFAULT '',"
    "  created_at INTEGER NOT NULL DEFAULT 0,"
    "  expires_at INTEGER NOT NULL DEFAULT 0,"
    "  pending_totp_hex TEXT NOT NULL DEFAULT ''"
    ");"
    "CREATE TABLE IF NOT EXISTS invites ("
    "  code TEXT PRIMARY KEY,"
    "  email_enc BLOB,"
    "  email_nonce BLOB,"
    "  email_tag BLOB,"
    "  has_email INTEGER NOT NULL DEFAULT 0,"
    "  reserved_username TEXT NOT NULL DEFAULT '',"
    "  created_by TEXT NOT NULL DEFAULT '',"
    "  expires_at INTEGER NOT NULL DEFAULT 0,"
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
    "  sent_at INTEGER NOT NULL DEFAULT 0,"
    "  expires_at INTEGER NOT NULL,"
    "  PRIMARY KEY (user_id, purpose)"
    ");"
    "CREATE TABLE IF NOT EXISTS reserved_usernames ("
    "  username TEXT PRIMARY KEY,"
    "  reason TEXT NOT NULL DEFAULT '',"
    "  invite_code TEXT NOT NULL DEFAULT '',"
    "  created_at INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS blocked_usernames ("
    "  username TEXT PRIMARY KEY,"
    "  reason TEXT NOT NULL DEFAULT '',"
    "  created_at INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS audit_events ("
    "  seq INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  timestamp INTEGER NOT NULL,"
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
    "  created_at INTEGER NOT NULL DEFAULT 0,"
    "  rules TEXT NOT NULL DEFAULT '',"
    "  version INTEGER NOT NULL DEFAULT 1"
    ");"
    "CREATE TABLE IF NOT EXISTS user_roles " USER_ROLES_COLUMNS ";";

/* Columns added since the first schema, for databases made before them */
static const struct {
  const char *table, *column, *type;
} ADDED_COLUMNS[] = {
    {"auth_codes", "nonce", "TEXT NOT NULL DEFAULT ''"},
    {"user_sessions", "pending_totp_hex", "TEXT NOT NULL DEFAULT ''"},
    {"clients", "domain_id", "TEXT NOT NULL DEFAULT ''"},
    {"clients", "description", "TEXT NOT NULL DEFAULT ''"},
    {"clients", "version", "INTEGER NOT NULL DEFAULT 1"},
    {"domains", "description", "TEXT NOT NULL DEFAULT ''"},
    {"domains", "default_role", "TEXT NOT NULL DEFAULT ''"},
    {"domains", "discoverable", "INTEGER NOT NULL DEFAULT 0"},
    {"domains", "rules", "TEXT NOT NULL DEFAULT ''"},
    {"domains", "version", "INTEGER NOT NULL DEFAULT 1"},
};

static int has_column(sqlite3 *db, const char *table, const char *column) {
  sqlite3_stmt *stmt;
  const char *sql = "SELECT 1 FROM pragma_table_info(?) WHERE name=?";
  if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, table, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 2, column, -1, SQLITE_STATIC);
  int found = sqlite3_step(stmt) == SQLITE_ROW;
  sqlite3_finalize(stmt);
  return found;
}

/* Clients had a table of their own that said which domain they belong to. */
static const char *MOVE_DOMAIN_CLIENTS_SQL =
    "UPDATE clients SET domain_id=COALESCE((SELECT dc.domain_id"
    "  FROM domain_clients dc WHERE dc.client_id=clients.client_id"
    "  ORDER BY dc.domain_id LIMIT 1), '') WHERE domain_id='';"
    "DROP TABLE domain_clients;";

/* Roles belonged to no domain. A primary key can't be changed. */
static const char *REBUILD_USER_ROLES_SQL =
    "ALTER TABLE user_roles RENAME TO user_roles_old;"
    "CREATE TABLE user_roles " USER_ROLES_COLUMNS ";"
    "INSERT INTO user_roles (user_id, role_name, assigned_at)"
    "  SELECT user_id, role_name, assigned_at FROM user_roles_old;"
    "DROP TABLE user_roles_old;";

/* In one transaction, as several workers may start at once. */
static int update_schema(SqliteStore *ss) {
  sqlite3 *db = ss->db;
  if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
    return -1;
  int ok = 1;
  for (size_t i = 0; ok && i < sizeof(ADDED_COLUMNS) / sizeof(ADDED_COLUMNS[0]);
       i++) {
    int found = has_column(db, ADDED_COLUMNS[i].table, ADDED_COLUMNS[i].column);
    if (found == 0) {
      char sql[256];
      snprintf(sql, sizeof(sql), "ALTER TABLE %s ADD COLUMN %s %s",
               ADDED_COLUMNS[i].table, ADDED_COLUMNS[i].column,
               ADDED_COLUMNS[i].type);
      ok = sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
    } else if (found < 0) {
      ok = 0;
    }
  }
  if (ok && has_column(db, "domain_clients", "client_id") == 1)
    ok = sqlite3_exec(db, MOVE_DOMAIN_CLIENTS_SQL, NULL, NULL, NULL) ==
         SQLITE_OK;
  if (ok && has_column(db, "user_roles", "domain_id") == 0)
    ok =
        sqlite3_exec(db, REBUILD_USER_ROLES_SQL, NULL, NULL, NULL) == SQLITE_OK;
  if (ok && sql_make_indexes(&ss->shared.base) >= 0 &&
      sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK)
    return 0;
  sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
  return -1;
}

/* ---- For the code that both SQL backends share ---- */

static int sqlite_run(ForgoAuthStore *st, const char *sql, int n,
                      const char *const *params, SqlRow row, void *arg) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  for (int i = 0; i < n; i++) {
    char name[8];
    snprintf(name, sizeof(name), "$%d", i + 1);
    sqlite3_bind_text(stmt, sqlite3_bind_parameter_index(stmt, name), params[i],
                      -1, SQLITE_STATIC);
  }
  int reads = sqlite3_stmt_readonly(stmt), rows = 0, rc;
  while ((rc = db_step(ss, stmt)) == SQLITE_ROW) {
    const char *cols[SQL_COLUMNS];
    for (int i = 0; i < sqlite3_column_count(stmt) && i < SQL_COLUMNS; i++) {
      const char *text = (const char *)sqlite3_column_text(stmt, i);
      cols[i] = text ? text : "";
    }
    if (row)
      row(arg, cols);
    rows++;
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE)
    return -1;
  return reads ? rows : sqlite3_changes(ss->db);
}

static int sqlite_begin(ForgoAuthStore *st) {
  return db_exec((SqliteStore *)st, "BEGIN IMMEDIATE") == SQLITE_OK ? 0 : -1;
}

static int sqlite_commit(ForgoAuthStore *st) {
  return db_exec((SqliteStore *)st, "COMMIT") == SQLITE_OK ? 0 : -1;
}

static void sqlite_rollback(ForgoAuthStore *st) {
  db_exec((SqliteStore *)st, "ROLLBACK");
}

/* ---- Writes ---- */

/* Run a statement that writes: 0 if it changed a row, else -1. */
static int run_write(SqliteStore *ss, sqlite3_stmt *stmt) {
  int rc = db_step(ss, stmt);
  sqlite3_finalize(stmt);
  return (rc == SQLITE_DONE && sqlite3_changes(ss->db) > 0) ? 0 : -1;
}

/* The same for all rows with one value: how many it changed, or -1. */
static int run_count(SqliteStore *ss, const char *sql, const char *value) {
  sqlite3_stmt *stmt;
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, value, -1, SQLITE_STATIC);
  int rc = db_step(ss, stmt);
  sqlite3_finalize(stmt);
  return rc == SQLITE_DONE ? sqlite3_changes(ss->db) : -1;
}

static int sql_add_auth_code(ForgoAuthStore *st,
                             const ForgoAuthStoreAuthCode *a) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql = "INSERT INTO auth_codes (nonce, code, client_id, "
                    "redirect_uri, code_challenge,"
                    " scope, user_id, expires_at, used)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, a->nonce, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 2, a->code, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 3, a->client_id, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 4, a->redirect_uri, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 5, a->code_challenge, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 6, a->scope, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 7, a->user_id, -1, SQLITE_STATIC);
  sqlite3_bind_int64(stmt, 8, (sqlite3_int64)a->expires_at);
  sqlite3_bind_int(stmt, 9, a->used);
  return run_write(ss, stmt);
}

static int sql_add_device_code(ForgoAuthStore *st,
                               const ForgoAuthStoreDeviceCode *d) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql =
      "INSERT INTO device_codes (device_code, user_code, client_id, scope,"
      " user_id, expires_at, last_poll, authorized)"
      " VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, d->device_code, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 2, d->user_code, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 3, d->client_id, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 4, d->scope, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 5, d->user_id, -1, SQLITE_STATIC);
  sqlite3_bind_int64(stmt, 6, (sqlite3_int64)d->expires_at);
  sqlite3_bind_int64(stmt, 7, (sqlite3_int64)d->last_poll);
  sqlite3_bind_int(stmt, 8, d->authorized);
  return run_write(ss, stmt);
}

static int sql_set_device_poll(ForgoAuthStore *st, const char *dc,
                               time_t when) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql = "UPDATE device_codes SET last_poll=? WHERE device_code=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_int64(stmt, 1, (sqlite3_int64)(when));
  sqlite3_bind_text(stmt, 2, dc, -1, SQLITE_STATIC);
  return run_write(ss, stmt);
}

static int sql_deny_device_code(ForgoAuthStore *st, const char *uc) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql = "UPDATE device_codes SET authorized=-1 WHERE user_code=? "
                    "AND authorized=0";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, uc, -1, SQLITE_STATIC);
  return run_write(ss, stmt);
}

static int sql_add_session(ForgoAuthStore *st, const ForgoAuthStoreSession *s) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql =
      "INSERT INTO sessions (session_id, client_id, user_id, scope,"
      " refresh_token, created_at, expires_at, revoked)"
      " VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, s->session_id, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 2, s->client_id, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 3, s->user_id, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 4, s->scope, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 5, s->refresh_token, -1, SQLITE_STATIC);
  sqlite3_bind_int64(stmt, 6, (sqlite3_int64)s->created_at);
  sqlite3_bind_int64(stmt, 7, (sqlite3_int64)s->expires_at);
  sqlite3_bind_int(stmt, 8, s->revoked);
  return run_write(ss, stmt);
}

static int sql_add_user(ForgoAuthStore *st, const ForgoAuthStoreUser *u) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql =
      "INSERT INTO users (user_id, username, display_name, has_email,"
      " email_hash, email_enc, email_nonce, email_tag, email_verified,"
      " totp_secret_enc, totp_nonce, totp_tag, totp_last_step,"
      " recovery_codes_enc, recovery_nonce, recovery_tag, recovery_used_mask,"
      " status, created_at, expires_at)"
      " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, u->user_id, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 2, u->username, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 3, u->display_name, -1, SQLITE_STATIC);
  sqlite3_bind_int(stmt, 4, u->has_email);
  sqlite3_bind_blob(stmt, 5, u->email_hash, 32, SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 6, u->email_enc, (int)u->email_enc_len,
                    SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 7, u->email_nonce, 12, SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 8, u->email_tag, 16, SQLITE_STATIC);
  sqlite3_bind_int(stmt, 9, u->email_verified);
  sqlite3_bind_blob(stmt, 10, u->totp_secret_enc, (int)u->totp_secret_enc_len,
                    SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 11, u->totp_nonce, 12, SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 12, u->totp_tag, 16, SQLITE_STATIC);
  sqlite3_bind_int64(stmt, 13, (sqlite3_int64)u->totp_last_step);
  sqlite3_bind_blob(stmt, 14, u->recovery_codes_enc,
                    (int)u->recovery_codes_enc_len, SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 15, u->recovery_nonce, 12, SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 16, u->recovery_tag, 16, SQLITE_STATIC);
  sqlite3_bind_int(stmt, 17, u->recovery_used_mask);
  sqlite3_bind_int(stmt, 18, u->status);
  sqlite3_bind_int64(stmt, 19, (sqlite3_int64)u->created_at);
  sqlite3_bind_int64(stmt, 20, (sqlite3_int64)u->expires_at);
  return run_write(ss, stmt);
}

static int sql_set_user_display_name(ForgoAuthStore *st, const char *user_id,
                                     const char *display_name) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql = "UPDATE users SET display_name=? WHERE user_id=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, display_name, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 2, user_id, -1, SQLITE_STATIC);
  return run_write(ss, stmt);
}

static int sql_set_user_username(ForgoAuthStore *st, const char *user_id,
                                 const char *username) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql = "UPDATE users SET username=? WHERE user_id=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, username, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 2, user_id, -1, SQLITE_STATIC);
  return run_write(ss, stmt);
}

static int sql_set_user_status(ForgoAuthStore *st, const char *user_id,
                               int from, int to) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql =
      "UPDATE users SET status=? WHERE user_id=? AND (?=-1 OR status=?)";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_int64(stmt, 1, (sqlite3_int64)to);
  sqlite3_bind_text(stmt, 2, user_id, -1, SQLITE_STATIC);
  sqlite3_bind_int64(stmt, 3, (sqlite3_int64)from);
  sqlite3_bind_int64(stmt, 4, (sqlite3_int64)from);
  return run_write(ss, stmt);
}

static int sql_set_user_email(ForgoAuthStore *st, const ForgoAuthStoreUser *u) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql =
      "UPDATE users SET has_email=?, email_hash=?, email_enc=?, email_nonce=?, "
      "email_tag=?, email_verified=? WHERE user_id=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_int(stmt, 1, u->has_email);
  sqlite3_bind_blob(stmt, 2, u->email_hash, 32, SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 3, u->email_enc, (int)u->email_enc_len,
                    SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 4, u->email_nonce, 12, SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 5, u->email_tag, 16, SQLITE_STATIC);
  sqlite3_bind_int(stmt, 6, u->email_verified);
  sqlite3_bind_text(stmt, 7, u->user_id, -1, SQLITE_STATIC);
  return run_write(ss, stmt);
}

static int sql_set_email_verified(ForgoAuthStore *st, const char *user_id,
                                  const uint8_t *email_hash, int verified) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql = "UPDATE users SET email_verified=? WHERE user_id=?"
                    " AND (? IS NULL OR email_hash=?)";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_int(stmt, 1, verified);
  sqlite3_bind_text(stmt, 2, user_id, -1, SQLITE_STATIC);
  /* A NULL hash binds as NULL */
  sqlite3_bind_blob(stmt, 3, email_hash, 32, SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 4, email_hash, 32, SQLITE_STATIC);
  return run_write(ss, stmt);
}

static int sql_set_user_totp(ForgoAuthStore *st, const ForgoAuthStoreUser *u) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql = "UPDATE users SET totp_secret_enc=?, totp_nonce=?, "
                    "totp_tag=?, recovery_codes_enc=?, recovery_nonce=?, "
                    "recovery_tag=?, recovery_used_mask=0, "
                    "totp_last_step=MAX(totp_last_step, ?), "
                    "status=CASE WHEN status IN (3, 4) THEN 1 ELSE status END"
                    " WHERE user_id=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_blob(stmt, 1, u->totp_secret_enc, (int)u->totp_secret_enc_len,
                    SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 2, u->totp_nonce, 12, SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 3, u->totp_tag, 16, SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 4, u->recovery_codes_enc,
                    (int)u->recovery_codes_enc_len, SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 5, u->recovery_nonce, 12, SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 6, u->recovery_tag, 16, SQLITE_STATIC);
  sqlite3_bind_int64(stmt, 7, (sqlite3_int64)u->totp_last_step);
  sqlite3_bind_text(stmt, 8, u->user_id, -1, SQLITE_STATIC);
  return run_write(ss, stmt);
}

static int sql_add_user_session(ForgoAuthStore *st,
                                const ForgoAuthStoreUserSession *us) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql =
      "INSERT INTO user_sessions (session_id, user_id, auth_method, ip,"
      " user_agent, created_at, expires_at, pending_totp_hex)"
      " VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, us->session_id, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 2, us->user_id, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 3, us->auth_method, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 4, us->ip, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 5, us->user_agent, -1, SQLITE_STATIC);
  sqlite3_bind_int64(stmt, 6, (sqlite3_int64)us->created_at);
  sqlite3_bind_int64(stmt, 7, (sqlite3_int64)us->expires_at);
  sqlite3_bind_text(stmt, 8, us->pending_totp_hex, -1, SQLITE_STATIC);
  return run_write(ss, stmt);
}

static int sql_set_session_totp(ForgoAuthStore *st, const char *session_id,
                                const char *pending_totp_hex) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql =
      "UPDATE user_sessions SET pending_totp_hex=? WHERE session_id=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, pending_totp_hex, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 2, session_id, -1, SQLITE_STATIC);
  return run_write(ss, stmt);
}

/* ---- Email code operations ---- */

static int sql_add_email_code(ForgoAuthStore *st,
                              const ForgoAuthStoreEmailCode *c,
                              time_t renew_until) {
  SqliteStore *ss = (SqliteStore *)st;
  char now[24];
  snprintf(now, sizeof(now), "%lld", (long long)time(NULL));
  run_count(ss, "DELETE FROM email_codes WHERE expires_at<CAST(? AS INTEGER)",
            now);
  sqlite3_stmt *stmt;
  const char *sql = "INSERT INTO email_codes (user_id, purpose, nonce, "
                    "expires_at) VALUES (?, ?, ?, ?) ON CONFLICT (user_id, "
                    "purpose) DO UPDATE SET nonce=excluded.nonce, "
                    "used=0, sent_at=0, expires_at=excluded.expires_at WHERE "
                    "email_codes.used=1 OR email_codes.expires_at<=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, c->user_id, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 2, c->purpose, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 3, c->nonce, -1, SQLITE_STATIC);
  sqlite3_bind_int64(stmt, 4, (sqlite3_int64)c->expires_at);
  sqlite3_bind_int64(stmt, 5, (sqlite3_int64)renew_until);
  return run_write(ss, stmt);
}

static const ForgoAuthStoreEmailCode *sql_find_email_code(ForgoAuthStore *st,
                                                          const char *user_id,
                                                          const char *purpose) {
  SqliteStore *ss = (SqliteStore *)st;
  static ForgoAuthStoreEmailCode c;
  sqlite3_stmt *stmt;
  const char *sql = "SELECT nonce, 0, used, sent_at, expires_at FROM "
                    "email_codes WHERE user_id=? AND purpose=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return NULL;
  sqlite3_bind_text(stmt, 1, user_id, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 2, purpose, -1, SQLITE_STATIC);
  int found = db_step(ss, stmt) == SQLITE_ROW;
  if (found) {
    memset(&c, 0, sizeof(c));
    snprintf(c.user_id, sizeof(c.user_id), "%s", user_id);
    snprintf(c.purpose, sizeof(c.purpose), "%s", purpose);
    snprintf(c.nonce, sizeof(c.nonce), "%s",
             (const char *)sqlite3_column_text(stmt, 0));
    c.used = sqlite3_column_int(stmt, 2);
    c.sent_at = (time_t)sqlite3_column_int64(stmt, 3);
    c.expires_at = (time_t)sqlite3_column_int64(stmt, 4);
  }
  sqlite3_finalize(stmt);
  return found ? &c : NULL;
}

static int sql_take_email_send(ForgoAuthStore *st, const char *user_id,
                               const char *purpose, time_t now, int gap) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql = "UPDATE email_codes SET sent_at=? WHERE user_id=? AND "
                    "purpose=? AND sent_at<=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_int64(stmt, 1, (sqlite3_int64)now);
  sqlite3_bind_text(stmt, 2, user_id, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 3, purpose, -1, SQLITE_STATIC);
  sqlite3_bind_int64(stmt, 4, (sqlite3_int64)(now - gap));
  return run_write(ss, stmt);
}

static int sql_use_email_code(ForgoAuthStore *st, const char *user_id,
                              const char *purpose, const char *nonce) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql = "UPDATE email_codes SET used=1 WHERE user_id=? AND "
                    "purpose=? AND nonce=? AND used=0";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, user_id, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 2, purpose, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 3, nonce, -1, SQLITE_STATIC);
  return run_write(ss, stmt);
}

static int sql_add_audit_event(ForgoAuthStore *st,
                               const ForgoAuthStoreAuditEvent *ae) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql =
      "INSERT INTO audit_events (timestamp, event, actor_id, actor_type,"
      " target_id, ip, detail, severity)"
      " VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_int64(
      stmt, 1, (sqlite3_int64)(ae->timestamp ? ae->timestamp : time(NULL)));
  sqlite3_bind_text(stmt, 2, ae->event, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 3, ae->actor_id, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 4, ae->actor_type, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 5, ae->target_id, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 6, ae->ip, -1, SQLITE_STATIC);
  sqlite3_bind_text(stmt, 7, ae->detail, -1, SQLITE_STATIC);
  sqlite3_bind_int(stmt, 8, ae->severity);
  return run_write(ss, stmt);
}

/* ---- Auth code operations ---- */

static const ForgoAuthStoreAuthCode *sql_find_auth_code(ForgoAuthStore *st,
                                                        const char *code) {
  SqliteStore *ss = (SqliteStore *)st;

  sqlite3_stmt *stmt;
  const char *sql = "SELECT code, client_id, redirect_uri, code_challenge,"
                    " scope, expires_at, used, user_id, nonce"
                    " FROM auth_codes WHERE code=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return NULL;
  sqlite3_bind_text(stmt, 1, code, -1, SQLITE_STATIC);

  if (db_step(ss, stmt) != SQLITE_ROW) {
    sqlite3_finalize(stmt);
    return NULL;
  }

  ForgoAuthStoreAuthCode *a = &ss->result_auth_code;
  memset(a, 0, sizeof(*a));
  snprintf(a->code, sizeof(a->code), "%s",
           (const char *)sqlite3_column_text(stmt, 0));
  snprintf(a->client_id, sizeof(a->client_id), "%s",
           (const char *)sqlite3_column_text(stmt, 1));
  snprintf(a->redirect_uri, sizeof(a->redirect_uri), "%s",
           (const char *)sqlite3_column_text(stmt, 2));
  snprintf(a->code_challenge, sizeof(a->code_challenge), "%s",
           (const char *)sqlite3_column_text(stmt, 3));
  snprintf(a->scope, sizeof(a->scope), "%s",
           (const char *)sqlite3_column_text(stmt, 4));
  a->expires_at = (time_t)sqlite3_column_int64(stmt, 5);
  a->used = sqlite3_column_int(stmt, 6);
  snprintf(a->user_id, sizeof(a->user_id), "%s",
           (const char *)sqlite3_column_text(stmt, 7));
  snprintf(a->nonce, sizeof(a->nonce), "%s",
           (const char *)sqlite3_column_text(stmt, 8));
  a->occupied = 1;

  sqlite3_finalize(stmt);
  return a;
}

/* ---- Device code operations ---- */

static const ForgoAuthStoreDeviceCode *sql_find_device_code(ForgoAuthStore *st,
                                                            const char *dc) {
  SqliteStore *ss = (SqliteStore *)st;

  sqlite3_stmt *stmt;
  const char *sql = "SELECT device_code, user_code, client_id, scope,"
                    " user_id, expires_at, last_poll, authorized"
                    " FROM device_codes WHERE device_code=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return NULL;
  sqlite3_bind_text(stmt, 1, dc, -1, SQLITE_STATIC);

  if (db_step(ss, stmt) != SQLITE_ROW) {
    sqlite3_finalize(stmt);
    return NULL;
  }

  ForgoAuthStoreDeviceCode *d = &ss->result_device_code;
  memset(d, 0, sizeof(*d));
  snprintf(d->device_code, sizeof(d->device_code), "%s",
           (const char *)sqlite3_column_text(stmt, 0));
  snprintf(d->user_code, sizeof(d->user_code), "%s",
           (const char *)sqlite3_column_text(stmt, 1));
  snprintf(d->client_id, sizeof(d->client_id), "%s",
           (const char *)sqlite3_column_text(stmt, 2));
  snprintf(d->scope, sizeof(d->scope), "%s",
           (const char *)sqlite3_column_text(stmt, 3));
  snprintf(d->user_id, sizeof(d->user_id), "%s",
           (const char *)sqlite3_column_text(stmt, 4));
  d->expires_at = (time_t)sqlite3_column_int64(stmt, 5);
  d->last_poll = (time_t)sqlite3_column_int64(stmt, 6);
  d->authorized = sqlite3_column_int(stmt, 7);
  d->occupied = 1;

  sqlite3_finalize(stmt);
  return d;
}

static const ForgoAuthStoreDeviceCode *
sql_find_device_by_user_code(ForgoAuthStore *st, const char *uc) {
  SqliteStore *ss = (SqliteStore *)st;

  sqlite3_stmt *stmt;
  const char *sql = "SELECT device_code, user_code, client_id, scope,"
                    " user_id, expires_at, last_poll, authorized"
                    " FROM device_codes WHERE user_code=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return NULL;
  sqlite3_bind_text(stmt, 1, uc, -1, SQLITE_STATIC);

  if (db_step(ss, stmt) != SQLITE_ROW) {
    sqlite3_finalize(stmt);
    return NULL;
  }

  ForgoAuthStoreDeviceCode *d = &ss->result_device_code;
  memset(d, 0, sizeof(*d));
  snprintf(d->device_code, sizeof(d->device_code), "%s",
           (const char *)sqlite3_column_text(stmt, 0));
  snprintf(d->user_code, sizeof(d->user_code), "%s",
           (const char *)sqlite3_column_text(stmt, 1));
  snprintf(d->client_id, sizeof(d->client_id), "%s",
           (const char *)sqlite3_column_text(stmt, 2));
  snprintf(d->scope, sizeof(d->scope), "%s",
           (const char *)sqlite3_column_text(stmt, 3));
  snprintf(d->user_id, sizeof(d->user_id), "%s",
           (const char *)sqlite3_column_text(stmt, 4));
  d->expires_at = (time_t)sqlite3_column_int64(stmt, 5);
  d->last_poll = (time_t)sqlite3_column_int64(stmt, 6);
  d->authorized = sqlite3_column_int(stmt, 7);
  d->occupied = 1;

  sqlite3_finalize(stmt);
  return d;
}

/* ---- Session operations ---- */

static const ForgoAuthStoreSession *
sql_find_session(ForgoAuthStore *st, const char *refresh_token) {
  SqliteStore *ss = (SqliteStore *)st;

  sqlite3_stmt *stmt;
  const char *sql = "SELECT session_id, client_id, user_id, scope,"
                    " refresh_token, created_at, expires_at, revoked"
                    " FROM sessions WHERE refresh_token=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return NULL;
  sqlite3_bind_text(stmt, 1, refresh_token, -1, SQLITE_STATIC);

  if (db_step(ss, stmt) != SQLITE_ROW) {
    sqlite3_finalize(stmt);
    return NULL;
  }

  ForgoAuthStoreSession *s = &ss->result_session;
  memset(s, 0, sizeof(*s));
  snprintf(s->session_id, sizeof(s->session_id), "%s",
           (const char *)sqlite3_column_text(stmt, 0));
  snprintf(s->client_id, sizeof(s->client_id), "%s",
           (const char *)sqlite3_column_text(stmt, 1));
  snprintf(s->user_id, sizeof(s->user_id), "%s",
           (const char *)sqlite3_column_text(stmt, 2));
  snprintf(s->scope, sizeof(s->scope), "%s",
           (const char *)sqlite3_column_text(stmt, 3));
  snprintf(s->refresh_token, sizeof(s->refresh_token), "%s",
           (const char *)sqlite3_column_text(stmt, 4));
  s->created_at = (time_t)sqlite3_column_int64(stmt, 5);
  s->expires_at = (time_t)sqlite3_column_int64(stmt, 6);
  s->revoked = sqlite3_column_int(stmt, 7);
  s->occupied = 1;

  sqlite3_finalize(stmt);
  return s;
}

static int sql_revoke_session(ForgoAuthStore *st, const char *refresh_token) {
  SqliteStore *ss = (SqliteStore *)st;

  sqlite3_stmt *stmt;
  const char *sql = "UPDATE sessions SET revoked=1 WHERE refresh_token=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, refresh_token, -1, SQLITE_STATIC);
  db_step(ss, stmt);
  sqlite3_finalize(stmt);
  return (sqlite3_changes(ss->db) == 0) ? -1 : 0;
}

/* ---- Token revocation operations ---- */

static int sql_add_revoked_token(ForgoAuthStore *st, const char *jti,
                                 time_t expires_at) {
  SqliteStore *ss = (SqliteStore *)st;

  sqlite3_stmt *stmt;
  const char *sql =
      "INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, jti, -1, SQLITE_STATIC);
  sqlite3_bind_int64(stmt, 2, (sqlite3_int64)expires_at);
  int rc = db_step(ss, stmt);
  sqlite3_finalize(stmt);
  return (rc == SQLITE_DONE) ? 0 : -1;
}

static int sql_is_token_revoked(ForgoAuthStore *st, const char *jti) {
  SqliteStore *ss = (SqliteStore *)st;

  sqlite3_stmt *stmt;
  const char *sql = "SELECT 1 FROM revoked_tokens WHERE jti=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, jti, -1, SQLITE_STATIC);
  int rc = db_step(ss, stmt);
  sqlite3_finalize(stmt);
  return rc == SQLITE_ROW ? 1 : rc == SQLITE_DONE ? 0 : -1;
}

/* ---- Helper: load a user row from an sqlite3_stmt ---- */

/* ---- User operations ---- */

static int sql_next_user_id(ForgoAuthStore *st, const char *after, char *out,
                            size_t cap) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  out[0] = '\0';
  if (db_prepare(
          ss,
          "SELECT user_id FROM users WHERE user_id>? ORDER BY user_id LIMIT 1",
          &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, after, -1, SQLITE_STATIC);
  int rc = db_step(ss, stmt);
  if (rc == SQLITE_ROW)
    snprintf(out, cap, "%s", (const char *)sqlite3_column_text(stmt, 0));
  sqlite3_finalize(stmt);
  return rc == SQLITE_ROW ? 1 : rc == SQLITE_DONE ? 0 : -1;
}

static int sql_reseal_user(ForgoAuthStore *st, const ForgoAuthStoreUser *before,
                           const ForgoAuthStoreUser *now) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_stmt *stmt;
  const char *sql =
      "UPDATE users SET email_hash=?, email_enc=?, email_nonce=?, email_tag=?,"
      " totp_secret_enc=?, totp_nonce=?, totp_tag=?, recovery_codes_enc=?,"
      " recovery_nonce=?, recovery_tag=? WHERE user_id=?"
      " AND COALESCE(email_nonce, zeroblob(12))=?"
      " AND COALESCE(totp_nonce, zeroblob(12))=?"
      " AND COALESCE(recovery_nonce, zeroblob(12))=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  const struct {
    const uint8_t *data;
    size_t len;
  } blobs[] = {{now->email_hash, 32},
               {now->email_enc, now->email_enc_len},
               {now->email_nonce, 12},
               {now->email_tag, 16},
               {now->totp_secret_enc, now->totp_secret_enc_len},
               {now->totp_nonce, 12},
               {now->totp_tag, 16},
               {now->recovery_codes_enc, now->recovery_codes_enc_len},
               {now->recovery_nonce, 12},
               {now->recovery_tag, 16},
               {NULL, 0}, /* user_id */
               {before->email_nonce, 12},
               {before->totp_nonce, 12},
               {before->recovery_nonce, 12}};
  for (int i = 0; i < 14; i++)
    if (blobs[i].data)
      sqlite3_bind_blob(stmt, i + 1, blobs[i].data, (int)blobs[i].len,
                        SQLITE_STATIC);
  sqlite3_bind_text(stmt, 11, before->user_id, -1, SQLITE_STATIC);
  return run_write(ss, stmt);
}

/* ---- User session operations ---- */

static const ForgoAuthStoreUserSession *
sql_find_user_session(ForgoAuthStore *st, const char *sid) {
  SqliteStore *ss = (SqliteStore *)st;

  sqlite3_stmt *stmt;
  const char *sql = "SELECT session_id, user_id, auth_method, created_at,"
                    " expires_at, ip, user_agent, pending_totp_hex"
                    " FROM user_sessions WHERE session_id=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return NULL;
  sqlite3_bind_text(stmt, 1, sid, -1, SQLITE_STATIC);

  if (db_step(ss, stmt) != SQLITE_ROW) {
    sqlite3_finalize(stmt);
    return NULL;
  }

  ForgoAuthStoreUserSession *us = &ss->result_user_session;
  memset(us, 0, sizeof(*us));
  snprintf(us->session_id, sizeof(us->session_id), "%s",
           (const char *)sqlite3_column_text(stmt, 0));
  snprintf(us->user_id, sizeof(us->user_id), "%s",
           (const char *)sqlite3_column_text(stmt, 1));
  snprintf(us->auth_method, sizeof(us->auth_method), "%s",
           (const char *)sqlite3_column_text(stmt, 2));
  us->created_at = (time_t)sqlite3_column_int64(stmt, 3);
  us->expires_at = (time_t)sqlite3_column_int64(stmt, 4);
  const char *ip_val = (const char *)sqlite3_column_text(stmt, 5);
  snprintf(us->ip, sizeof(us->ip), "%s", ip_val ? ip_val : "");
  const char *ua_val = (const char *)sqlite3_column_text(stmt, 6);
  snprintf(us->user_agent, sizeof(us->user_agent), "%s", ua_val ? ua_val : "");
  snprintf(us->pending_totp_hex, sizeof(us->pending_totp_hex), "%s",
           (const char *)sqlite3_column_text(stmt, 7));
  us->occupied = 1;

  sqlite3_finalize(stmt);
  return us;
}

static int sql_revoke_user_session(ForgoAuthStore *st, const char *sid) {
  SqliteStore *ss = (SqliteStore *)st;

  sqlite3_stmt *stmt;
  const char *sql = "DELETE FROM user_sessions WHERE session_id=?";
  if (db_prepare(ss, sql, &stmt) != SQLITE_OK)
    return -1;
  sqlite3_bind_text(stmt, 1, sid, -1, SQLITE_STATIC);
  db_step(ss, stmt);
  sqlite3_finalize(stmt);
  return (sqlite3_changes(ss->db) == 0) ? -1 : 0;
}

static int sql_revoke_user_sessions_for_user(ForgoAuthStore *st,
                                             const char *user_id) {
  return run_count((SqliteStore *)st,
                   "DELETE FROM user_sessions WHERE user_id=?", user_id);
}

/* ---- Invite operations ---- */

/* ---- Reserved username operations ---- */

/* ---- Blocked username operations ---- */

/* ---- Audit event operations ---- */

/* ---- Lifecycle ---- */

static sqlite3 *open_db(const char *path) {
  sqlite3 *db;
  if (sqlite3_open(path, &db) != SQLITE_OK) {
    fprintf(stderr, "forgo_auth_store_sqlite: failed to open %s: %s\n", path,
            sqlite3_errmsg(db));
    sqlite3_close(db);
    return NULL;
  }
  /* Set busy timeout BEFORE any writes so concurrent opens don't fail */
  sqlite3_busy_timeout(db, 5000);
  sqlite3_exec(db, "PRAGMA journal_mode=WAL", NULL, NULL, NULL);
  /* What was answered with ok, such as a revoked token, outlasts a power cut */
  sqlite3_exec(db, "PRAGMA synchronous=FULL", NULL, NULL, NULL);
  return db;
}

static void sql_disconnect(ForgoAuthStore *st) {
  SqliteStore *ss = (SqliteStore *)st;
  sqlite3_close(ss->db);
  ss->db = NULL;
}

static int sql_connect(ForgoAuthStore *st) {
  SqliteStore *ss = (SqliteStore *)st;
  if (!ss->db)
    ss->db = open_db(ss->path);
  return ss->db ? 0 : -1;
}

static void sql_destroy(ForgoAuthStore *st) {
  SqliteStore *ss = (SqliteStore *)st;
  /* All of it in one file, for whoever copies only that */
  if (ss->db)
    sqlite3_wal_checkpoint_v2(ss->db, NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL,
                              NULL);
  sqlite3_close(ss->db);
  free(ss->path);
  free(ss);
}

/* ---- Vtable ---- */

static const ForgoAuthStoreOps sql_ops = {
    .find_client = sql_find_client,
    .put_client = sql_put_client,
    .remove_client = sql_remove_client,
    .list_clients = sql_list_clients,
    .find_auth_code = sql_find_auth_code,
    .add_auth_code = sql_add_auth_code,
    .consume_auth_code = sql_consume_auth_code,
    .find_device_code = sql_find_device_code,
    .find_device_by_user_code = sql_find_device_by_user_code,
    .add_device_code = sql_add_device_code,
    .set_device_poll = sql_set_device_poll,
    .approve_device_code = sql_approve_device_code,
    .deny_device_code = sql_deny_device_code,
    .consume_device_code = sql_consume_device_code,
    .find_session = sql_find_session,
    .add_session = sql_add_session,
    .consume_session = sql_consume_session,
    .revoke_session_family = sql_revoke_session_family,
    .revoke_sessions_for_user = sql_revoke_sessions_for_user,
    .is_family_active = sql_is_family_active,
    .revoke_session = sql_revoke_session,
    .add_revoked_token = sql_add_revoked_token,
    .is_token_revoked = sql_is_token_revoked,
    .find_user = sql_find_user,
    .find_user_by_username = sql_find_user_by_username,
    .find_user_by_email_hash = sql_find_user_by_email_hash,
    .add_user = sql_add_user,
    .set_user_display_name = sql_set_user_display_name,
    .set_user_username = sql_set_user_username,
    .set_user_status = sql_set_user_status,
    .set_user_email = sql_set_user_email,
    .set_email_verified = sql_set_email_verified,
    .set_user_totp = sql_set_user_totp,
    .next_user_id = sql_next_user_id,
    .reseal_user = sql_reseal_user,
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
    .find_user_session = sql_find_user_session,
    .add_user_session = sql_add_user_session,
    .set_session_totp = sql_set_session_totp,
    .revoke_user_session = sql_revoke_user_session,
    .revoke_user_sessions_for_user = sql_revoke_user_sessions_for_user,
    .list_user_sessions = sql_list_user_sessions,
    .find_invite = sql_find_invite,
    .add_invite = sql_add_invite,
    .redeem_invite = sql_redeem_invite,
    .add_email_code = sql_add_email_code,
    .find_email_code = sql_find_email_code,
    .take_email_send = sql_take_email_send,
    .use_email_code = sql_use_email_code,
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
    .add_audit_event = sql_add_audit_event,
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
    .disconnect = sql_disconnect,
    .connect = sql_connect,
    .destroy = sql_destroy,
};

/* ---- Constructor ---- */

ForgoAuthStore *forgo_auth_store_sqlite_create(const char *db_path) {
  SqliteStore *ss = calloc(1, sizeof(SqliteStore));
  if (!ss)
    return NULL;

  size_t path_len = strlen(db_path) + 1;
  ss->path = malloc(path_len);
  if (!ss->path) {
    free(ss);
    return NULL;
  }
  memcpy(ss->path, db_path, path_len);
  ss->db = open_db(db_path);
  if (!ss->db) {
    free(ss->path);
    free(ss);
    return NULL;
  }

  ss->shared.base.ops = &sql_ops;
  ss->shared.run = sqlite_run;
  ss->shared.begin = sqlite_begin;
  ss->shared.commit = sqlite_commit;
  ss->shared.rollback = sqlite_rollback;
  ss->shared.hex_before = "hex(";
  ss->shared.hex_after = ")";
  ss->shared.bytes_before = "unhex(";
  ss->shared.bytes_after = ")";
  ss->shared.hash_to_hex = "hex(secret_hash)";
  ss->shared.hex_to_hash = "unhex($1)";

  char *err = NULL;
  if (sqlite3_exec(ss->db, SCHEMA_SQL, NULL, NULL, &err) != SQLITE_OK) {
    fprintf(stderr, "forgo_auth_store_sqlite: schema error: %s\n",
            err ? err : "unknown");
    sqlite3_free(err);
    sql_destroy(&ss->shared.base); /* frees ss: base is its first member */
    /* cppcheck-suppress memleak */
    return NULL;
  }

  if (update_schema(ss) != 0) {
    fprintf(stderr, "forgo_auth_store_sqlite: schema update failed: %s\n",
            sqlite3_errmsg(ss->db));
    sql_destroy(&ss->shared.base); /* frees ss: base is its first member */
    /* cppcheck-suppress memleak */
    return NULL;
  }

  /* cppcheck-suppress memleak */
  return &ss->shared.base;
}

int forgo_auth_store_sqlite_backup(const char *db_path, const char *to,
                                   char *why, size_t cap) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  int ok =
      sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK &&
      sqlite3_busy_timeout(db, 30000) == SQLITE_OK &&
      sqlite3_prepare_v2(db, "VACUUM INTO ?", -1, &stmt, NULL) == SQLITE_OK &&
      sqlite3_bind_text(stmt, 1, to, -1, SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_step(stmt) == SQLITE_DONE;
  if (!ok)
    snprintf(why, cap, "%s", sqlite3_errmsg(db));
  sqlite3_finalize(stmt);
  sqlite3_close(db);
  return ok ? 0 : -1;
}

#endif /* FORGO_SQLITE */
