/*
    forgo_auth_store_sql.h
    ----------------------
    What the SQL backends share. Only for them.
*/

#ifndef FORGO_AUTH_STORE_SQL_H
#define FORGO_AUTH_STORE_SQL_H

#include "forgo_auth_store.h"

/* Gets each row of a query. NULL in a column is "". */
typedef void (*SqlRow)(void *arg, const char *const *cols);

typedef enum {
  SQL_LOCK_LOGIN,
  SQL_LOCK_USER,
  SQL_LOCK_CLIENT,
  SQL_LOCK_ENDING, /* one for all, and before the others */
  SQL_LOCK_NAME    /* a username: alone */
} SqlLock;

/* How a backend begins: st, sst and its own type are the same pointer. */
typedef struct {
  ForgoAuthStore base;

  /* Run one statement with n text parameters, $1 to $n. How many rows it gave
     or changed, or -1. */
  int (*run)(ForgoAuthStore *st, const char *sql, int n,
             const char *const *params, SqlRow row, void *arg);
  int (*begin)(ForgoAuthStore *st);
  int (*commit)(ForgoAuthStore *st);
  void (*rollback)(ForgoAuthStore *st);
  /* Within a transaction and until it ends, keep others from changing the
     sessions of a login, a user or a client, or with shared, only those who
     lock it without. Always in this order. NULL if a transaction is alone
     anyway. */
  int (*lock)(ForgoAuthStore *st, SqlLock what, const char *id, int shared);
  /* A client's secret_hash, to and from hex */
  const char *hash_to_hex, *hex_to_hash;
  /* What makes hex of a column with bytes, before and after its name */
  const char *hex_before, *hex_after;
  /* And what makes bytes of a parameter with hex */
  const char *bytes_before, *bytes_after;

  /* What find_* returned last */
  ForgoAuthStoreClient found_client;
  ForgoAuthStoreDomain found_domain;
  ForgoAuthStoreUser found_user;
  ForgoAuthStoreInvite found_invite;
  ForgoAuthStoreReservedUsername found_reserved;
  ForgoAuthStoreBlockedUsername found_blocked;
} SqlStore;

/* Most columns that a query may have */
#define SQL_COLUMNS 24

/* ---- Filters of lists ---- */

#define SQL_FILTER_PARAMS 32

/* What a list is about: "" or "WHERE ...", with values for $1 and so on.
   Begin with {0}. */
typedef struct {
  char where[2048];
  const char *params[SQL_FILTER_PARAMS];
  int n;
  char text[2048]; /* the values */
  size_t used;
  int failed; /* it was too much: then the list fails */
} SqlFilter;

typedef enum { SQL_IS, SQL_IS_NUMBER, SQL_BEGINS } SqlMatch;

void sql_filter_add(SqlFilter *f, const char *condition);
/* That one of the columns has this text in it, in any case. col2 and col3 may
   be NULL. */
void sql_filter_search(SqlFilter *f, const char *search, const char *col1,
                       const char *col2, const char *col3);
/* That a column is, or begins with, one of these, with commas between. Empty
   ones don't count, and without any, all rows are let through. */
void sql_filter_words(SqlFilter *f, const char *col, const char *csv,
                      SqlMatch match);
void sql_filter_number(SqlFilter *f, const char *col, const char *op,
                       long long value);

const ForgoAuthStoreClient *sql_find_client(ForgoAuthStore *st, const char *id);
int sql_put_client(ForgoAuthStore *st, const ForgoAuthStoreClient *c);
int sql_remove_client(ForgoAuthStore *st, const char *id);
int sql_list_clients(ForgoAuthStore *st, const char *domain_id,
                     ForgoAuthStoreClient *out, int max);
int sql_list_clients_q(ForgoAuthStore *st, const ForgoAuthStoreListQuery *q,
                       ForgoAuthStoreClient *out, int max,
                       ForgoAuthStoreListResult *result);

const ForgoAuthStoreDomain *sql_find_domain(ForgoAuthStore *st, const char *id);
int sql_put_domain(ForgoAuthStore *st, const ForgoAuthStoreDomain *d);
int sql_remove_domain(ForgoAuthStore *st, const char *id,
                      ForgoAuthStoreRemoved *removed);
int sql_list_domains(ForgoAuthStore *st, ForgoAuthStoreDomain *out, int max);
int sql_list_domains_q(ForgoAuthStore *st, const ForgoAuthStoreListQuery *q,
                       ForgoAuthStoreDomain *out, int max,
                       ForgoAuthStoreListResult *result);

int sql_add_user_role(ForgoAuthStore *st, const char *user_id,
                      const char *domain_id, const char *role_name);
int sql_remove_user_role(ForgoAuthStore *st, const char *user_id,
                         const char *domain_id, const char *role_name);
int sql_list_user_roles(ForgoAuthStore *st, const char *user_id,
                        const char *domain_id, ForgoAuthStoreUserRole *out,
                        int max);

int sql_is_family_active(ForgoAuthStore *st, const char *session_id);
int sql_consume_auth_code(ForgoAuthStore *st, const char *code,
                          const ForgoAuthStoreSession *next);
int sql_consume_device_code(ForgoAuthStore *st, const char *dc,
                            const ForgoAuthStoreSession *next);
int sql_consume_session(ForgoAuthStore *st, const char *refresh_token,
                        const ForgoAuthStoreSession *next);
int sql_approve_device_code(ForgoAuthStore *st, const char *uc,
                            const char *user_id, const char *scope);
int sql_revoke_session_family(ForgoAuthStore *st, const char *session_id);
int sql_revoke_sessions_for_user(ForgoAuthStore *st, const char *user_id);

int sql_remove_user(ForgoAuthStore *st, const char *user_id);
int sql_use_recovery_code(ForgoAuthStore *st, const char *user_id, int index,
                          int new_status);
int sql_redeem_invite(ForgoAuthStore *st, const char *code, time_t now,
                      const ForgoAuthStoreUser *u);
int sql_count_login_failure(ForgoAuthStore *st, const char *user_id,
                            const char *place, int max, time_t now);
int sql_is_login_locked(ForgoAuthStore *st, const char *user_id,
                        const char *place, time_t now);
int sql_clear_login_failures(ForgoAuthStore *st, const char *user_id,
                             const char *place);
int sql_use_totp_step(ForgoAuthStore *st, const char *user_id, uint64_t step);

int sql_get_setting(ForgoAuthStore *st, const char *name, char *out,
                    size_t cap);
int sql_set_setting(ForgoAuthStore *st, const char *name, const char *value,
                    const char *before);
int sql_next_setting(ForgoAuthStore *st, const char *prefix, const char *after,
                     char *out, size_t cap);

int sql_purge(ForgoAuthStore *st, time_t now);

const ForgoAuthStoreUser *sql_find_user(ForgoAuthStore *st,
                                        const char *user_id);
const ForgoAuthStoreUser *sql_find_user_by_username(ForgoAuthStore *st,
                                                    const char *username);
const ForgoAuthStoreUser *sql_find_user_by_email_hash(ForgoAuthStore *st,
                                                      const uint8_t hash[32]);
int sql_list_users(ForgoAuthStore *st, ForgoAuthStoreUser *out, int max);
int sql_list_users_q(ForgoAuthStore *st, const ForgoAuthStoreListQuery *q,
                     ForgoAuthStoreUser *out, int max,
                     ForgoAuthStoreListResult *result);
int sql_list_user_sessions(ForgoAuthStore *st, const char *user_id,
                           ForgoAuthStoreUserSession *out, int max);
int sql_list_user_sessions_q(ForgoAuthStore *st,
                             const ForgoAuthStoreListQuery *q,
                             ForgoAuthStoreUserSession *out, int max,
                             ForgoAuthStoreListResult *result);
const ForgoAuthStoreInvite *sql_find_invite(ForgoAuthStore *st,
                                            const char *code);
int sql_list_invites(ForgoAuthStore *st, ForgoAuthStoreInvite *out, int max);
int sql_list_invites_q(ForgoAuthStore *st, const ForgoAuthStoreListQuery *q,
                       ForgoAuthStoreInvite *out, int max,
                       ForgoAuthStoreListResult *result);
const ForgoAuthStoreReservedUsername *
sql_find_reserved_username(ForgoAuthStore *st, const char *username);
const ForgoAuthStoreBlockedUsername *
sql_find_blocked_username(ForgoAuthStore *st, const char *username);
int sql_list_reserved_usernames(ForgoAuthStore *st,
                                ForgoAuthStoreReservedUsername *out, int max);
int sql_list_blocked_usernames(ForgoAuthStore *st,
                               ForgoAuthStoreBlockedUsername *out, int max);
int sql_list_reserved_usernames_q(ForgoAuthStore *st,
                                  const ForgoAuthStoreListQuery *q,
                                  ForgoAuthStoreReservedUsername *out, int max,
                                  ForgoAuthStoreListResult *result);
int sql_list_blocked_usernames_q(ForgoAuthStore *st,
                                 const ForgoAuthStoreListQuery *q,
                                 ForgoAuthStoreBlockedUsername *out, int max,
                                 ForgoAuthStoreListResult *result);
int sql_list_audit_events(ForgoAuthStore *st,
                          const ForgoAuthStoreAuditFilter *a,
                          ForgoAuthStoreAuditEvent *out, int max);
int sql_list_audit_events_q(ForgoAuthStore *st,
                            const ForgoAuthStoreListQuery *q,
                            const ForgoAuthStoreAuditFilter *a,
                            ForgoAuthStoreAuditEvent *out, int max,
                            ForgoAuthStoreListResult *result);
int sql_count_audit_events(ForgoAuthStore *st, const char *event_prefix,
                           time_t since);
int sql_audit_event_seq(ForgoAuthStore *st);

int sql_add_invite(ForgoAuthStore *st, const ForgoAuthStoreInvite *i);
int sql_remove_invite(ForgoAuthStore *st, const char *code);
int sql_add_reserved_username(ForgoAuthStore *st,
                              const ForgoAuthStoreReservedUsername *r);
int sql_remove_reserved_username(ForgoAuthStore *st, const char *username);
int sql_add_blocked_username(ForgoAuthStore *st,
                             const ForgoAuthStoreBlockedUsername *b);
int sql_remove_blocked_username(ForgoAuthStore *st, const char *username);

/* "name ON table(column);..." */
extern const char *const SQL_INDEXES;

/* After the tables and columns are there, in the same transaction. 0, or 1 if
   one can't be made as things are, or -1 */
int sql_make_indexes(ForgoAuthStore *st);

#endif /* FORGO_AUTH_STORE_SQL_H */
