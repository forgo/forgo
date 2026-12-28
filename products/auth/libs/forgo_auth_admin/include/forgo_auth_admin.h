/*
    forgo_auth_admin.h
    -------------
    Admin REST API logic for forgo-auth-server.

    Provides CRUD operations for clients, scopes, and roles.
    All functions are HTTP-agnostic -- they take parsed parameters
    and return JSON response strings.

    Authentication: Bearer token verified with constant-time comparison.
*/

#ifndef FORGO_AUTH_ADMIN_H
#define FORGO_AUTH_ADMIN_H

#include "forgo_auth_config.h"
#include "forgo_auth_store.h"
#include "forgo_auth_vault.h"

#include <stddef.h>

#define FORGO_AUTH_ADMIN_MAX_JSON 65536

/* ---- Admin context ---- */

typedef struct {
  ForgoAuthConfig *config;     /* settings: a reload replaces them */
  ForgoAuthStore *store;       /* live store */
  const ForgoAuthVault *vault; /* encrypts users' secrets */
} ForgoAuthAdminCtx;

/* ---- Authentication ---- */

/*
 * Verify admin bearer token. Returns 0 if valid, -1 if not.
 * Uses constant-time comparison.
 */
int forgo_auth_admin_verify_token(const ForgoAuthAdminCtx *ctx,
                                  const char *bearer_token);

/* ---- Client CRUD ---- */

int forgo_auth_admin_list_clients(const ForgoAuthAdminCtx *ctx,
                                  const ForgoAuthStoreListQuery *q, char *json,
                                  size_t cap);
int forgo_auth_admin_get_client(const ForgoAuthAdminCtx *ctx,
                                const char *client_id, char *json, size_t cap);
int forgo_auth_admin_create_client(ForgoAuthAdminCtx *ctx, const char *body,
                                   char *json, size_t cap);
int forgo_auth_admin_update_client(ForgoAuthAdminCtx *ctx,
                                   const char *client_id, const char *body,
                                   char *json, size_t cap);
int forgo_auth_admin_delete_client(ForgoAuthAdminCtx *ctx,
                                   const char *client_id, char *json,
                                   size_t cap);

/* ---- Scope CRUD (domain-scoped) ---- */

int forgo_auth_admin_list_scopes(const ForgoAuthAdminCtx *ctx,
                                 const char *domain_id, char *json, size_t cap);
int forgo_auth_admin_create_scope(ForgoAuthAdminCtx *ctx, const char *body,
                                  char *json, size_t cap);
int forgo_auth_admin_delete_scope(ForgoAuthAdminCtx *ctx, const char *domain_id,
                                  const char *name, char *json, size_t cap);

/* ---- Role CRUD (domain-scoped) ---- */

int forgo_auth_admin_list_roles(const ForgoAuthAdminCtx *ctx,
                                const char *domain_id, char *json, size_t cap);
int forgo_auth_admin_create_role(ForgoAuthAdminCtx *ctx, const char *body,
                                 char *json, size_t cap);
int forgo_auth_admin_update_role(ForgoAuthAdminCtx *ctx, const char *domain_id,
                                 const char *name, const char *body, char *json,
                                 size_t cap);
int forgo_auth_admin_delete_role(ForgoAuthAdminCtx *ctx, const char *domain_id,
                                 const char *name, char *json, size_t cap);

/* ---- Domain CRUD ---- */

int forgo_auth_admin_list_domains(const ForgoAuthAdminCtx *ctx,
                                  const ForgoAuthStoreListQuery *q, char *json,
                                  size_t cap);
int forgo_auth_admin_get_domain(const ForgoAuthAdminCtx *ctx,
                                const char *domain_id, char *json, size_t cap);
int forgo_auth_admin_create_domain(ForgoAuthAdminCtx *ctx, const char *body,
                                   char *json, size_t cap);
int forgo_auth_admin_update_domain(ForgoAuthAdminCtx *ctx,
                                   const char *domain_id, const char *body,
                                   char *json, size_t cap);
int forgo_auth_admin_delete_domain(ForgoAuthAdminCtx *ctx,
                                   const char *domain_id, char *json,
                                   size_t cap);

/* ---- User Role Management ---- */

int forgo_auth_admin_list_user_roles(const ForgoAuthAdminCtx *ctx,
                                     const char *user_id, char *json,
                                     size_t cap);
int forgo_auth_admin_add_user_role(ForgoAuthAdminCtx *ctx, const char *user_id,
                                   const char *body, char *json, size_t cap);
int forgo_auth_admin_remove_user_role(ForgoAuthAdminCtx *ctx,
                                      const char *user_id,
                                      const char *domain_id, const char *role,
                                      char *json, size_t cap);

/* ---- User CRUD ---- */

int forgo_auth_admin_list_users(const ForgoAuthAdminCtx *ctx,
                                const ForgoAuthStoreListQuery *q, char *json,
                                size_t cap);
int forgo_auth_admin_get_user(const ForgoAuthAdminCtx *ctx, const char *user_id,
                              char *json, size_t cap);
int forgo_auth_admin_create_user(ForgoAuthAdminCtx *ctx, const char *body,
                                 char *json, size_t cap);
int forgo_auth_admin_update_user(ForgoAuthAdminCtx *ctx, const char *user_id,
                                 const char *body, char *json, size_t cap);
int forgo_auth_admin_delete_user(ForgoAuthAdminCtx *ctx, const char *user_id,
                                 char *json, size_t cap);
int forgo_auth_admin_approve_user(ForgoAuthAdminCtx *ctx, const char *user_id,
                                  char *json, size_t cap);

/* ---- User Session Management ---- */

/* End a user's browser sessions and the logins of their applications. 0, or -1
   if it wasn't saved. */
int forgo_auth_admin_end_logins(ForgoAuthAdminCtx *ctx, const char *user_id);

int forgo_auth_admin_list_user_sessions(const ForgoAuthAdminCtx *ctx,
                                        const char *user_id, char *json,
                                        size_t cap);
int forgo_auth_admin_revoke_user_sessions(ForgoAuthAdminCtx *ctx,
                                          const char *user_id, char *json,
                                          size_t cap);
int forgo_auth_admin_list_all_sessions(const ForgoAuthAdminCtx *ctx,
                                       const ForgoAuthStoreListQuery *q,
                                       char *json, size_t cap);

/* ---- Invite CRUD ---- */

int forgo_auth_admin_list_invites(const ForgoAuthAdminCtx *ctx,
                                  const ForgoAuthStoreListQuery *q, char *json,
                                  size_t cap);
int forgo_auth_admin_create_invite(ForgoAuthAdminCtx *ctx, const char *body,
                                   char *json, size_t cap);
int forgo_auth_admin_delete_invite(ForgoAuthAdminCtx *ctx, const char *code,
                                   char *json, size_t cap);

/* ---- Username Governance ---- */

int forgo_auth_admin_list_reserved_usernames(const ForgoAuthAdminCtx *ctx,
                                             const ForgoAuthStoreListQuery *q,
                                             char *json, size_t cap);
int forgo_auth_admin_add_reserved_username(ForgoAuthAdminCtx *ctx,
                                           const char *body, char *json,
                                           size_t cap);
int forgo_auth_admin_remove_reserved_username(ForgoAuthAdminCtx *ctx,
                                              const char *username, char *json,
                                              size_t cap);
int forgo_auth_admin_list_blocked_usernames(const ForgoAuthAdminCtx *ctx,
                                            const ForgoAuthStoreListQuery *q,
                                            char *json, size_t cap);
int forgo_auth_admin_add_blocked_username(ForgoAuthAdminCtx *ctx,
                                          const char *body, char *json,
                                          size_t cap);
int forgo_auth_admin_remove_blocked_username(ForgoAuthAdminCtx *ctx,
                                             const char *username, char *json,
                                             size_t cap);

/* Batch operations */
int forgo_auth_admin_batch_add_reserved(ForgoAuthAdminCtx *ctx,
                                        const char *body, char *json,
                                        size_t cap);
int forgo_auth_admin_batch_remove_reserved(ForgoAuthAdminCtx *ctx,
                                           const char *body, char *json,
                                           size_t cap);
int forgo_auth_admin_batch_add_blocked(ForgoAuthAdminCtx *ctx, const char *body,
                                       char *json, size_t cap);
int forgo_auth_admin_batch_remove_blocked(ForgoAuthAdminCtx *ctx,
                                          const char *body, char *json,
                                          size_t cap);

/* ---- Username availability ---- */

int forgo_auth_admin_check_username(const ForgoAuthAdminCtx *ctx,
                                    const char *username, char *json,
                                    size_t cap);

/* ---- Config operations ---- */

int forgo_auth_admin_reload_config(ForgoAuthAdminCtx *ctx, char *json,
                                   size_t cap);

/* ---- Health checks ---- */

int forgo_auth_admin_health(char *json, size_t cap);
int forgo_auth_admin_ready(const ForgoAuthAdminCtx *ctx, char *json,
                           size_t cap);

/* ---- Audit Log ---- */

void forgo_auth_admin_audit_log(ForgoAuthAdminCtx *ctx, const char *event,
                                const char *actor_id, const char *actor_type,
                                const char *target_id, const char *ip,
                                const char *detail, int severity);

int forgo_auth_admin_list_logs(const ForgoAuthAdminCtx *ctx,
                               const char *type_filter, time_t since, int limit,
                               char *json, size_t cap);
int forgo_auth_admin_list_logs_q(const ForgoAuthAdminCtx *ctx,
                                 const ForgoAuthStoreListQuery *q,
                                 const char *type_filter, time_t since,
                                 char *json, size_t cap);

int forgo_auth_admin_log_stats(const ForgoAuthAdminCtx *ctx, char *json,
                               size_t cap);

/* ---- Entity serialization helpers (used by main.c for SSE) ---- */

#include "forgo_auth_util.h"
#include "forgo_json.h"

const char *forgo_auth_admin_user_status_name(int status);
void forgo_auth_admin_json_write_links(ForgoJsonWriter *w,
                                       const ForgoAuthStoreDomain *d);
void forgo_auth_admin_json_write_user(ForgoJsonWriter *w,
                                      const ForgoAuthStoreUser *u);
void forgo_auth_admin_json_write_audit_event(ForgoJsonWriter *w,
                                             const ForgoAuthStoreAuditEvent *e);

#endif /* FORGO_AUTH_ADMIN_H */
