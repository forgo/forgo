/*
    forgo_auth_store.h
    -------------
    Storage abstraction for the OAuth server.

    Provides a vtable-based interface so the server can use in-memory
    storage (default) or SQLite (optional, compile with -DFORGO_SQLITE).

    Supports clients, auth codes, device codes, sessions (refresh tokens),
    revoked token tracking, users, user sessions, invites, and
    username governance (reserved/blocked usernames).
*/

#ifndef FORGO_AUTH_STORE_H
#define FORGO_AUTH_STORE_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* ---- Field sizes (match forgo_auth_oauth.h) ---- */

#define FORGO_AUTH_STORE_MAX_ID 128
#define FORGO_AUTH_STORE_MAX_SECRET 128
#define FORGO_AUTH_STORE_MAX_CODE 64
#define FORGO_AUTH_STORE_MAX_SCOPE 256
#define FORGO_AUTH_STORE_MAX_URI 1024
#define FORGO_AUTH_STORE_MAX_USER_CODE 10
#define FORGO_AUTH_STORE_MAX_ROLE 128
#define FORGO_AUTH_STORE_MAX_USERNAME 33 /* 32 chars + NUL */
#define FORGO_AUTH_STORE_MAX_DISPLAY_NAME 128
#define FORGO_AUTH_STORE_MAX_ENCRYPTED 512 /* encrypted PII blob */
#define FORGO_AUTH_STORE_MAX_INVITE_CODE 64
#define FORGO_AUTH_STORE_MAX_REASON 256
#define FORGO_AUTH_STORE_MAX_IP 46
#define FORGO_AUTH_STORE_MAX_USER_AGENT 256

#define FORGO_AUTH_STORE_MAX_DOMAIN_ID 128
#define FORGO_AUTH_STORE_MAX_SETTING_NAME 160
#define FORGO_AUTH_STORE_MAX_SETTING 80

/* User status values */
#define FORGO_AUTH_STORE_USER_PENDING 0
#define FORGO_AUTH_STORE_USER_ACTIVE 1
#define FORGO_AUTH_STORE_USER_DISABLED 2
#define FORGO_AUTH_STORE_USER_EMAIL_UNVERIFIED 3
#define FORGO_AUTH_STORE_USER_SETUP_REQUIRED 4

/* ---- Data structures ---- */

typedef struct {
  char client_id[FORGO_AUTH_STORE_MAX_ID];
  uint8_t secret_hash[32];
  int has_secret;
  char redirect_uri[FORGO_AUTH_STORE_MAX_URI];
  int confidential;
  int grant_types;                                 /* bitmask */
  char allowed_scopes[FORGO_AUTH_STORE_MAX_SCOPE]; /* space-separated */
  /* The domain it belongs to. If there is none with this id, nobody may log in
     through the client. */
  char domain_id[FORGO_AUTH_STORE_MAX_DOMAIN_ID];
  char description[FORGO_AUTH_STORE_MAX_SCOPE];
  int version; /* 0 = not saved yet */
  int occupied;
} ForgoAuthStoreClient;

typedef struct {
  char code[FORGO_AUTH_STORE_MAX_CODE];
  char client_id[FORGO_AUTH_STORE_MAX_ID];
  char redirect_uri[FORGO_AUTH_STORE_MAX_URI];
  char code_challenge[FORGO_AUTH_STORE_MAX_CODE];
  char scope[FORGO_AUTH_STORE_MAX_SCOPE];
  char user_id[FORGO_AUTH_STORE_MAX_ID];  /* who approved it */
  char nonce[FORGO_AUTH_STORE_MAX_SCOPE]; /* for the id_token (OIDC) */
  time_t expires_at;
  int used;
  int occupied;
} ForgoAuthStoreAuthCode;

typedef struct {
  char device_code[FORGO_AUTH_STORE_MAX_CODE];
  char user_code[FORGO_AUTH_STORE_MAX_USER_CODE];
  char client_id[FORGO_AUTH_STORE_MAX_ID];
  char scope[FORGO_AUTH_STORE_MAX_SCOPE];
  char user_id[FORGO_AUTH_STORE_MAX_ID]; /* set on approval (empty=no user) */
  time_t expires_at;
  time_t last_poll;
  int authorized; /* 0=pending, 1=approved, -1=denied */
  int occupied;
} ForgoAuthStoreDeviceCode;

/* Session (tracks refresh tokens) */
typedef struct {
  int occupied;
  /* The login it comes from: a rotated token keeps it (its family) */
  char session_id[64];
  char client_id[FORGO_AUTH_STORE_MAX_ID];
  char user_id
      [FORGO_AUTH_STORE_MAX_ID]; /* authenticated user (empty for client_credentials) */
  char scope[FORGO_AUTH_STORE_MAX_SCOPE];
  char refresh_token[FORGO_AUTH_STORE_MAX_CODE];
  time_t created_at;
  time_t expires_at;
  int revoked;
} ForgoAuthStoreSession;

/* Revoked token record */
typedef struct {
  int occupied;
  char jti[64];
  time_t expires_at; /* original token expiry (cleanup after) */
} ForgoAuthStoreRevokedToken;

/* User */
typedef struct {
  int occupied;
  char user_id[FORGO_AUTH_STORE_MAX_ID];        /* "usr_xxxxxxxxxxxx" */
  char username[FORGO_AUTH_STORE_MAX_USERNAME]; /* lowercase, no @ */
  char display_name[FORGO_AUTH_STORE_MAX_DISPLAY_NAME];
  int has_email;          /* 0/1 — email_hash valid? */
  uint8_t email_hash[32]; /* HMAC of the normalized address */
  uint8_t email_enc[FORGO_AUTH_STORE_MAX_ENCRYPTED];
  size_t email_enc_len;
  uint8_t email_nonce[12]; /* ChaCha20 nonce */
  uint8_t email_tag[16];   /* Poly1305 tag */
  int email_verified;      /* 0/1 */
  uint8_t totp_secret_enc[FORGO_AUTH_STORE_MAX_ENCRYPTED];
  size_t totp_secret_enc_len;
  uint8_t totp_nonce[12];
  uint8_t totp_tag[16];
  uint64_t totp_last_step; /* last used TOTP time step (replay guard) */
  uint8_t recovery_codes_enc[FORGO_AUTH_STORE_MAX_ENCRYPTED];
  size_t recovery_codes_enc_len;
  uint8_t recovery_nonce[12];
  uint8_t recovery_tag[16];
  uint16_t recovery_used_mask; /* bitmask: which codes used */
  int status;                  /* 0=pending..4=setup_required */
  time_t created_at;
  time_t expires_at; /* 0=no expiry */
} ForgoAuthStoreUser;

/* A code sent by email: one for each user and purpose. The code itself isn't
   here, but what the server makes it from with its key. */
typedef struct {
  char user_id[FORGO_AUTH_STORE_MAX_ID];
  char purpose[80];
  char nonce[33];
  int used;
  time_t sent_at; /* 0 = not yet */
  time_t expires_at;
} ForgoAuthStoreEmailCode;

/* User session (login sessions, separate from OAuth refresh tokens) */
typedef struct {
  int occupied;
  char session_id[FORGO_AUTH_STORE_MAX_CODE]; /* cookie value */
  char user_id[FORGO_AUTH_STORE_MAX_ID];
  char auth_method[16];                             /* "passkey" or "totp" */
  char ip[FORGO_AUTH_STORE_MAX_IP];                 /* client IP at login */
  char user_agent[FORGO_AUTH_STORE_MAX_USER_AGENT]; /* browser User-Agent */
  time_t created_at;
  time_t expires_at;
  /* TOTP secret being enrolled, encrypted: nonce, tag and ciphertext in hex */
  char pending_totp_hex[128];
} ForgoAuthStoreUserSession;

/* Invite */
typedef struct {
  int occupied;
  char code[FORGO_AUTH_STORE_MAX_INVITE_CODE];
  uint8_t email_enc[FORGO_AUTH_STORE_MAX_ENCRYPTED];
  size_t email_enc_len;
  uint8_t email_nonce[12];
  uint8_t email_tag[16];
  int has_email;
  char reserved_username[FORGO_AUTH_STORE_MAX_USERNAME];
  char created_by[FORGO_AUTH_STORE_MAX_ID];
  time_t expires_at;
  int used;
} ForgoAuthStoreInvite;

/* Why a username is reserved that was so by an invite */
#define FORGO_AUTH_STORE_FOR_INVITE "pre-reserved for invite"

/* Reserved username */
typedef struct {
  int occupied;
  char username[FORGO_AUTH_STORE_MAX_USERNAME];
  char reason[FORGO_AUTH_STORE_MAX_REASON];
  char invite_code[FORGO_AUTH_STORE_MAX_INVITE_CODE];
  time_t created_at;
} ForgoAuthStoreReservedUsername;

/* Blocked username */
typedef struct {
  int occupied;
  char username[FORGO_AUTH_STORE_MAX_USERNAME];
  char reason[FORGO_AUTH_STORE_MAX_REASON];
  time_t created_at;
} ForgoAuthStoreBlockedUsername;

/* Audit event */
#define FORGO_AUTH_STORE_MAX_AUDIT_DETAIL 256

typedef struct {
  int occupied;
  int seq; /* unique monotonic id (ring index / autoincrement) */
  time_t timestamp;
  char event[64];
  char actor_id[128];
  char actor_type[16];
  char target_id[128];
  char ip[FORGO_AUTH_STORE_MAX_IP];
  char detail[FORGO_AUTH_STORE_MAX_AUDIT_DETAIL];
  int severity; /* 0=info, 1=warning, 2=critical */
} ForgoAuthStoreAuditEvent;

typedef struct {
  const char *event_prefix; /* NULL=all */
  time_t since;             /* 0=no lower bound */
  int severity;             /* -1=all, 0/1/2=exact */
} ForgoAuthStoreAuditFilter;

/* Domain: an application, or several that share users' roles. It has clients,
   scopes, and roles that say which of the scopes a user may have. */
#define FORGO_AUTH_STORE_MAX_DOMAIN_NAME 256
#define FORGO_AUTH_STORE_MAX_SCOPE_NAME 128
#define FORGO_AUTH_STORE_MAX_DOMAIN_SCOPES 32
#define FORGO_AUTH_STORE_MAX_DOMAIN_ROLES 16
#define FORGO_AUTH_STORE_MAX_DOMAIN_LINKS 8

typedef struct {
  char name[FORGO_AUTH_STORE_MAX_SCOPE_NAME];
  char description[FORGO_AUTH_STORE_MAX_DOMAIN_NAME];
} ForgoAuthStoreScope;

typedef struct {
  char name[FORGO_AUTH_STORE_MAX_ROLE];
  char scopes[1024]; /* space-separated */
} ForgoAuthStoreRole;

typedef struct {
  char label[FORGO_AUTH_STORE_MAX_DOMAIN_NAME];
  char url[FORGO_AUTH_STORE_MAX_URI];
} ForgoAuthStoreLink;

/* Large: a list of them belongs on the heap */
typedef struct {
  int occupied;
  char domain_id[FORGO_AUTH_STORE_MAX_DOMAIN_ID];
  char display_name[FORGO_AUTH_STORE_MAX_DOMAIN_NAME];
  char description[FORGO_AUTH_STORE_MAX_DOMAIN_NAME];
  char audience_url
      [FORGO_AUTH_STORE_MAX_URI]; /* JWT aud claim for this domain */
  char icon_url[FORGO_AUTH_STORE_MAX_URI];
  char default_role[FORGO_AUTH_STORE_MAX_ROLE];
  int discoverable;
  int members_only; /* only users who were given a role may log in */
  ForgoAuthStoreScope scopes[FORGO_AUTH_STORE_MAX_DOMAIN_SCOPES];
  int num_scopes;
  ForgoAuthStoreRole roles[FORGO_AUTH_STORE_MAX_DOMAIN_ROLES];
  int num_roles;
  ForgoAuthStoreLink links[FORGO_AUTH_STORE_MAX_DOMAIN_LINKS];
  int num_links;
  int version; /* 0 = not saved yet */
  time_t created_at;
  int unreadable; /* only in lists: its rules can't be read. It isn't found, so
                     nobody can use it, but it can be removed. */
} ForgoAuthStoreDomain;

/* A role a user was given, in one domain. domain_id is "" for those of older
   versions that nobody could tell the domain of: they give nothing. */
typedef struct {
  int occupied;
  char user_id[FORGO_AUTH_STORE_MAX_ID];
  char domain_id[FORGO_AUTH_STORE_MAX_DOMAIN_ID];
  char role_name[FORGO_AUTH_STORE_MAX_ROLE];
  time_t assigned_at;
} ForgoAuthStoreUserRole;

/* What went with a domain */
typedef struct {
  int clients;
  int user_roles;
} ForgoAuthStoreRemoved;

/* ---- List query (paginated / sorted / filtered) ---- */

#define FORGO_AUTH_STORE_SORT_ASC 0
#define FORGO_AUTH_STORE_SORT_DESC 1

typedef struct {
  int offset;           /* 0-based */
  int limit;            /* 0 = default */
  const char *sort_col; /* NULL = default (implementation picks) */
  int sort_dir;         /* ASC or DESC */
  const char *search;   /* substring match on primary text field, NULL = none */
  int status_filter;    /* -1 = all, 0..4 = exact match (users only) */
  const char
      *status_csv; /* comma-separated status values, NULL = use status_filter */
  const char *
      method; /* auth_method match (sessions only), NULL = any; comma-separated for multi */
} ForgoAuthStoreListQuery;

typedef struct {
  int count; /* rows returned in this page */
  int total; /* total matching rows (for pagination UI) */
} ForgoAuthStoreListResult;

/* ---- Storage operations vtable ----

   Reading and writing are separate, and mean the same in every backend:

   - find_* returns a record to read, or NULL. It is valid until the next
     call about the same kind of record: copy what is needed longer. It is
     const, as a change to it would not be saved.
   - Everything else that writes does so before it returns, and returns 0
     when it did. A caller must not act as if a write happened without
     checking that.
   - put_* saves a whole record: a new one if its version is 0, else the next
     version of the one that was read. It returns 1, and changes nothing, if
     there is one already or somebody else changed it since: read it again.
   - consume_* and use_* are for what may be used once. The check and the
     change are one step, so of several requests (in any worker or replica)
     exactly one gets 0. */

typedef struct ForgoAuthStore ForgoAuthStore;

typedef struct {
  /* Client ops */
  const ForgoAuthStoreClient *(*find_client)(ForgoAuthStore *st,
                                             const char *id);
  int (*put_client)(ForgoAuthStore *st, const ForgoAuthStoreClient *c);
  /* With its codes and refresh tokens */
  int (*remove_client)(ForgoAuthStore *st, const char *id);
  /* Those of one domain, or all with NULL, by id. How many, or -1. */
  int (*list_clients)(ForgoAuthStore *st, const char *domain_id,
                      ForgoAuthStoreClient *out, int max);

  /* Auth code ops */
  const ForgoAuthStoreAuthCode *(*find_auth_code)(ForgoAuthStore *st,
                                                  const char *code);
  int (*add_auth_code)(ForgoAuthStore *st, const ForgoAuthStoreAuthCode *a);
  int (*consume_auth_code)(ForgoAuthStore *st, const char *code,
                           const ForgoAuthStoreSession *next);

  /* Device code ops */
  const ForgoAuthStoreDeviceCode *(*find_device_code)(ForgoAuthStore *st,
                                                      const char *dc);
  const ForgoAuthStoreDeviceCode *(*find_device_by_user_code)(
      ForgoAuthStore *st, const char *uc);
  int (*add_device_code)(ForgoAuthStore *st, const ForgoAuthStoreDeviceCode *d);
  int (*set_device_poll)(ForgoAuthStore *st, const char *dc, time_t when);
  /* Approve a pending code for a user, who was shown this scope: the login
     has it from now on, and not what the device asked for */
  int (*approve_device_code)(ForgoAuthStore *st, const char *uc,
                             const char *user_id, const char *scope);
  int (*deny_device_code)(ForgoAuthStore *st, const char *uc);
  /* Take an approved code, once */
  int (*consume_device_code)(ForgoAuthStore *st, const char *dc,
                             const ForgoAuthStoreSession *next);

  /* Session ops (refresh tokens) */
  const ForgoAuthStoreSession *(*find_session)(ForgoAuthStore *st,
                                               const char *refresh_token);
  int (*add_session)(ForgoAuthStore *st, const ForgoAuthStoreSession *s);
  /* Revoke a token that isn't revoked yet, for rotation. Like the consume_*
     of codes, it saves the session that comes next in the same step: both
     happen or neither, and nobody sees one without the other. 0 if it was
     taken, 1 if it was used already, -1 if the store failed. */
  int (*consume_session)(ForgoAuthStore *st, const char *refresh_token,
                         const ForgoAuthStoreSession *next);
  /* How many were revoked, or -1 if it failed. No session that is being saved
     at the time gets away. */
  int (*revoke_session_family)(ForgoAuthStore *st, const char *session_id);
  /* Also what would begin a session yet: the user's codes that weren't used,
     and approved devices. Those aren't counted. */
  int (*revoke_sessions_for_user)(ForgoAuthStore *st, const char *user_id);
  /* Whether the login still has a refresh token: 1 or 0, or -1 if that can't
     be known */
  int (*is_family_active)(ForgoAuthStore *st, const char *session_id);
  int (*revoke_session)(ForgoAuthStore *st, const char *refresh_token);

  /* Token revocation ops */
  int (*add_revoked_token)(ForgoAuthStore *st, const char *jti,
                           time_t expires_at);
  /* 1 or 0, or -1 if that can't be known: not to be taken as "no" */
  int (*is_token_revoked)(ForgoAuthStore *st, const char *jti);

  /* User ops */
  const ForgoAuthStoreUser *(*find_user)(ForgoAuthStore *st,
                                         const char *user_id);
  const ForgoAuthStoreUser *(*find_user_by_username)(ForgoAuthStore *st,
                                                     const char *username);
  /* The one who has verified that this address is theirs. There is at most one:
     what would make another fails. An address that nobody verified yet says
     nothing about whose it is. */
  const ForgoAuthStoreUser *(*find_user_by_email_hash)(ForgoAuthStore *st,
                                                       const uint8_t hash[32]);
  int (*add_user)(ForgoAuthStore *st, const ForgoAuthStoreUser *u);
  /* Each saves one part of a user and leaves the rest alone, so that of two
     requests at once, neither undoes the other. */
  int (*set_user_display_name)(ForgoAuthStore *st, const char *user_id,
                               const char *display_name);
  int (*set_user_username)(ForgoAuthStore *st, const char *user_id,
                           const char *username);
  /* Only from the status `from`, or from any with -1 */
  int (*set_user_status)(ForgoAuthStore *st, const char *user_id, int from,
                         int to);
  /* u's email, encrypted, with its hash and whether it is verified */
  int (*set_user_email)(ForgoAuthStore *st, const ForgoAuthStoreUser *u);
  /* Only while the user still has the email with this hash, unless NULL */
  int (*set_email_verified)(ForgoAuthStore *st, const char *user_id,
                            const uint8_t *email_hash, int verified);
  /* u's TOTP secret and recovery codes, all of them unused, and the time step
     of the code that confirmed it. A user who still had to do this is active
     then. */
  int (*set_user_totp)(ForgoAuthStore *st, const ForgoAuthStoreUser *u);
  /* The first user_id after this one ("" for the first of all). 1, or 0 if
     there is none, or -1 if the store failed. out isn't after. */
  int (*next_user_id)(ForgoAuthStore *st, const char *after, char *out,
                      size_t cap);
  /* Save the encrypted fields of now, and email_hash, if the user still has
     those of before. */
  int (*reseal_user)(ForgoAuthStore *st, const ForgoAuthStoreUser *before,
                     const ForgoAuthStoreUser *now);

  /* Settings of the store itself. get: 1, or 0 and "" if it isn't set, or -1
     if the store failed. set: only if it is still before. "" is not set, in
     both. */
  int (*get_setting)(ForgoAuthStore *st, const char *name, char *out,
                     size_t cap);
  int (*set_setting)(ForgoAuthStore *st, const char *name, const char *value,
                     const char *before);
  /* The first name after this one of those that begin with prefix. 1, or 0 if
     there is none, or -1 if the store failed. out isn't after. */
  int (*next_setting)(ForgoAuthStore *st, const char *prefix, const char *after,
                      char *out, size_t cap);
  /* Failed logins, counted for each place they come from: see main.c. The one
     that makes max of them locks the place out, for 5 minutes and then for
     twice as long each time, up to a day. After 30 quiet days it is all
     forgotten. */
  int (*count_login_failure)(ForgoAuthStore *st, const char *user_id,
                             const char *place, int max, time_t now);
  /* 1 or 0, or -1 if that can't be known */
  int (*is_login_locked)(ForgoAuthStore *st, const char *user_id,
                         const char *place, time_t now);
  int (*clear_login_failures)(ForgoAuthStore *st, const char *user_id,
                              const char *place);
  /* Use the time step of a TOTP code. Fails if it or a later one was used. */
  int (*use_totp_step)(ForgoAuthStore *st, const char *user_id, uint64_t step);
  /* Mark a recovery code used, set the user's status, and end all logins, in
     one step. Fails for a user who is pending or disabled. */
  int (*use_recovery_code)(ForgoAuthStore *st, const char *user_id, int index,
                           int new_status);
  int (*list_users)(ForgoAuthStore *st, ForgoAuthStoreUser *out, int max);
  /* With their sessions, refresh tokens and roles */
  int (*remove_user)(ForgoAuthStore *st, const char *user_id);

  /* User session ops */
  const ForgoAuthStoreUserSession *(*find_user_session)(ForgoAuthStore *st,
                                                        const char *session_id);
  int (*add_user_session)(ForgoAuthStore *st,
                          const ForgoAuthStoreUserSession *s);
  int (*set_session_totp)(ForgoAuthStore *st, const char *session_id,
                          const char *pending_totp_hex);
  int (*revoke_user_session)(ForgoAuthStore *st, const char *session_id);
  /* How many, or -1 if it failed */
  int (*revoke_user_sessions_for_user)(ForgoAuthStore *st, const char *user_id);
  int (*list_user_sessions)(ForgoAuthStore *st, const char *user_id,
                            ForgoAuthStoreUserSession *out, int max);

  /* Invite ops */
  const ForgoAuthStoreInvite *(*find_invite)(ForgoAuthStore *st,
                                             const char *code);
  /* With reserved_username, that name is reserved for it in the same step, or
     if it was reserved already, only linked to it. 1 if another invite that
     can still be used is for this name. */
  int (*add_invite)(ForgoAuthStore *st, const ForgoAuthStoreInvite *inv);
  /* Use an invite and add its user, both or neither, and free the username it
     reserved. 1 if the invite was used or has expired, -1 if the user couldn't
     be added, for example as the name is taken. */
  int (*redeem_invite)(ForgoAuthStore *st, const char *code, time_t now,
                       const ForgoAuthStoreUser *u);

  /* Email code ops. Each is one step: -1 if it doesn't apply. */
  /* Save a new code, unless there is an unused one that lasts longer than
     renew_until: that one stays. */
  int (*add_email_code)(ForgoAuthStore *st, const ForgoAuthStoreEmailCode *c,
                        time_t renew_until);
  const ForgoAuthStoreEmailCode *(*find_email_code)(ForgoAuthStore *st,
                                                    const char *user_id,
                                                    const char *purpose);
  /* Leave to send it now, if it wasn't in the last gap seconds */
  int (*take_email_send)(ForgoAuthStore *st, const char *user_id,
                         const char *purpose, time_t now, int gap);
  int (*use_email_code)(ForgoAuthStore *st, const char *user_id,
                        const char *purpose, const char *nonce);
  int (*list_invites)(ForgoAuthStore *st, ForgoAuthStoreInvite *out, int max);
  /* With the reservation that it brought. One that was there before stays. */
  int (*remove_invite)(ForgoAuthStore *st, const char *code);

  /* Reserved username ops */
  const ForgoAuthStoreReservedUsername *(*find_reserved_username)(
      ForgoAuthStore *st, const char *username);
  int (*add_reserved_username)(ForgoAuthStore *st,
                               const ForgoAuthStoreReservedUsername *r);
  /* An unused invite for this name is then for any */
  int (*remove_reserved_username)(ForgoAuthStore *st, const char *username);
  int (*list_reserved_usernames)(ForgoAuthStore *st,
                                 ForgoAuthStoreReservedUsername *out, int max);

  /* Blocked username ops */
  const ForgoAuthStoreBlockedUsername *(*find_blocked_username)(
      ForgoAuthStore *st, const char *username);
  int (*add_blocked_username)(ForgoAuthStore *st,
                              const ForgoAuthStoreBlockedUsername *b);
  int (*remove_blocked_username)(ForgoAuthStore *st, const char *username);
  int (*list_blocked_usernames)(ForgoAuthStore *st,
                                ForgoAuthStoreBlockedUsername *out, int max);

  /* Audit event ops */
  /* The store sets seq, and the timestamp if it is 0 */
  int (*add_audit_event)(ForgoAuthStore *st, const ForgoAuthStoreAuditEvent *e);
  int (*list_audit_events)(ForgoAuthStore *st,
                           const ForgoAuthStoreAuditFilter *f,
                           ForgoAuthStoreAuditEvent *out, int max);
  int (*count_audit_events)(ForgoAuthStore *st, const char *event_prefix,
                            time_t since);
  /* The last one, 0 if there is none, or -1 */
  int (*audit_event_seq)(ForgoAuthStore *st);

  /* Domain ops */
  const ForgoAuthStoreDomain *(*find_domain)(ForgoAuthStore *st,
                                             const char *domain_id);
  /* Users lose the roles it doesn't have any more: they would have them again
     if there was one of the same name later. */
  int (*put_domain)(ForgoAuthStore *st, const ForgoAuthStoreDomain *d);
  /* By id. How many, or -1. */
  int (*list_domains)(ForgoAuthStore *st, ForgoAuthStoreDomain *out, int max);
  /* With its clients, and the roles users have in it. removed may be NULL. */
  int (*remove_domain)(ForgoAuthStore *st, const char *domain_id,
                       ForgoAuthStoreRemoved *removed);

  /* User role ops */
  /* 1 if the user has it already */
  int (*add_user_role)(ForgoAuthStore *st, const char *user_id,
                       const char *domain_id, const char *role_name);
  int (*remove_user_role)(ForgoAuthStore *st, const char *user_id,
                          const char *domain_id, const char *role_name);
  /* In one domain or all, of one user or all: NULL for all. How many, or -1. */
  int (*list_user_roles)(ForgoAuthStore *st, const char *user_id,
                         const char *domain_id, ForgoAuthStoreUserRole *out,
                         int max);

  /* Paginated list ops (coexist with old unpaginated versions) */
  int (*list_users_q)(ForgoAuthStore *st, const ForgoAuthStoreListQuery *q,
                      ForgoAuthStoreUser *out, int max,
                      ForgoAuthStoreListResult *result);
  int (*list_clients_q)(ForgoAuthStore *st, const ForgoAuthStoreListQuery *q,
                        ForgoAuthStoreClient *out, int max,
                        ForgoAuthStoreListResult *result);
  int (*list_domains_q)(ForgoAuthStore *st, const ForgoAuthStoreListQuery *q,
                        ForgoAuthStoreDomain *out, int max,
                        ForgoAuthStoreListResult *result);
  int (*list_invites_q)(ForgoAuthStore *st, const ForgoAuthStoreListQuery *q,
                        ForgoAuthStoreInvite *out, int max,
                        ForgoAuthStoreListResult *result);
  int (*list_reserved_usernames_q)(ForgoAuthStore *st,
                                   const ForgoAuthStoreListQuery *q,
                                   ForgoAuthStoreReservedUsername *out, int max,
                                   ForgoAuthStoreListResult *result);
  int (*list_blocked_usernames_q)(ForgoAuthStore *st,
                                  const ForgoAuthStoreListQuery *q,
                                  ForgoAuthStoreBlockedUsername *out, int max,
                                  ForgoAuthStoreListResult *result);
  int (*list_user_sessions_q)(ForgoAuthStore *st,
                              const ForgoAuthStoreListQuery *q,
                              ForgoAuthStoreUserSession *out, int max,
                              ForgoAuthStoreListResult *result);
  int (*list_audit_events_q)(ForgoAuthStore *st,
                             const ForgoAuthStoreListQuery *q,
                             const ForgoAuthStoreAuditFilter *f,
                             ForgoAuthStoreAuditEvent *out, int max,
                             ForgoAuthStoreListResult *result);

  /* Delete what has expired before now, and nobody needs any more. How many
     records, or -1. */
  int (*purge)(ForgoAuthStore *st, time_t now);

  /* Lifecycle */
  /* Around a fork: the parent disconnects first, and each child connects. A
     connection, or a lock on a file, can't be shared by processes. Nothing
     else may be called between the two, except destroy. */
  void (*disconnect)(ForgoAuthStore *st);
  int (*connect)(ForgoAuthStore *st);
  void (*destroy)(ForgoAuthStore *st);
} ForgoAuthStoreOps;

struct ForgoAuthStore {
  const ForgoAuthStoreOps *ops;
  /* Set when the store itself failed: it can't be reached, read or written. Not
     when it answered, for example that a name is taken. What a find_* that gave
     NULL meant can be told by it. The caller clears it. */
  int failed;
  /* Backend-specific data follows */
};

/* ---- In-memory backend ---- */

ForgoAuthStore *forgo_auth_store_memory_create(void);

/* ---- SQLite backend (optional, compile with -DFORGO_SQLITE) ---- */

#ifdef FORGO_SQLITE
ForgoAuthStore *forgo_auth_store_sqlite_create(const char *db_path);

/* Copy a database that may be in use, whole, to a file that isn't there yet.
   Returns 0, or -1 with the reason in why. */
int forgo_auth_store_sqlite_backup(const char *db_path, const char *to,
                                   char *why, size_t cap);
#endif

/* ---- PostgreSQL backend (optional, compile with -DFORGO_POSTGRES) ---- */

#ifdef FORGO_POSTGRES
ForgoAuthStore *forgo_auth_store_postgres_create(const char *connstring);
#endif

#endif /* FORGO_AUTH_STORE_H */
