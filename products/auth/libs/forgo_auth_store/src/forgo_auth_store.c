/*
    forgo_auth_store.c
    -------------
    In-memory storage backend.

    Tables of 4096 entries that are searched from the start.
*/

#include "forgo_auth_store.h"
#include "forgo_auth_store_rules.h"
#include "forgo_auth_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define STORE_CAP 4096
#define MAX_DOMAINS 128
#define MAX_SETTINGS 512

/* ========================================================================= */
/*  In-Memory Store                                                          */
/* ========================================================================= */

typedef struct {
  ForgoAuthStore base;
  ForgoAuthStoreClient clients[STORE_CAP];
  ForgoAuthStoreAuthCode auth_codes[STORE_CAP];
  ForgoAuthStoreDeviceCode device_codes[STORE_CAP];
  ForgoAuthStoreSession sessions[STORE_CAP];
  ForgoAuthStoreRevokedToken revoked_tokens[STORE_CAP];
  ForgoAuthStoreUser users[STORE_CAP];
  ForgoAuthStoreUserSession user_sessions[STORE_CAP];
  ForgoAuthStoreInvite invites[STORE_CAP];
  ForgoAuthStoreEmailCode email_codes[STORE_CAP];
  struct {
    char name[FORGO_AUTH_STORE_MAX_SETTING_NAME];
    char value[FORGO_AUTH_STORE_MAX_SETTING];
  } settings[MAX_SETTINGS];
  ForgoAuthStoreReservedUsername reserved_usernames[STORE_CAP];
  ForgoAuthStoreBlockedUsername blocked_usernames[STORE_CAP];
  ForgoAuthStoreAuditEvent audit_events[STORE_CAP];
  int audit_head;
  int audit_count;
  ForgoAuthStoreDomain domains[MAX_DOMAINS];
  ForgoAuthStoreUserRole user_roles[STORE_CAP];
  struct {
    char user_id[FORGO_AUTH_STORE_MAX_ID];
    char place[64];
    int attempts, locks;
    time_t locked_until, last_at;
  } login_failures[STORE_CAP];
} MemStore;

/* Forward declarations */
static int matches_event_prefix(const char *event, const char *prefix);

/* ---- Client operations ---- */

static ForgoAuthStoreClient *client_slot(MemStore *ms, const char *id) {
  for (int i = 0; i < STORE_CAP; i++)
    if (ms->clients[i].occupied && strcmp(ms->clients[i].client_id, id) == 0)
      return &ms->clients[i];
  return NULL;
}

static const ForgoAuthStoreClient *mem_find_client(ForgoAuthStore *st,
                                                   const char *id) {
  return client_slot((MemStore *)st, id);
}

static int mem_put_client(ForgoAuthStore *st, const ForgoAuthStoreClient *c) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreClient *e = client_slot(ms, c->client_id);
  if ((e ? e->version : 0) != c->version)
    return 1;
  for (int i = 0; !e && i < STORE_CAP; i++)
    if (!ms->clients[i].occupied)
      e = &ms->clients[i];
  if (!e)
    return -1; /* full */
  *e = *c;
  e->occupied = 1;
  e->version = c->version + 1;
  return 0;
}

static int mem_remove_client(ForgoAuthStore *st, const char *id) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreClient *e = client_slot(ms, id);
  if (!e)
    return -1;
  for (int i = 0; i < STORE_CAP; i++) {
    if (strcmp(ms->sessions[i].client_id, id) == 0)
      memset(&ms->sessions[i], 0, sizeof(ms->sessions[i]));
    if (strcmp(ms->auth_codes[i].client_id, id) == 0)
      memset(&ms->auth_codes[i], 0, sizeof(ms->auth_codes[i]));
    if (strcmp(ms->device_codes[i].client_id, id) == 0)
      memset(&ms->device_codes[i], 0, sizeof(ms->device_codes[i]));
  }
  memset(e, 0, sizeof(*e)); /* last: id may point into it */
  return 0;
}

static int cmp_client(const void *a, const void *b) {
  return strcmp(((const ForgoAuthStoreClient *)a)->client_id,
                ((const ForgoAuthStoreClient *)b)->client_id);
}

static int mem_list_clients(ForgoAuthStore *st, const char *domain_id,
                            ForgoAuthStoreClient *out, int max) {
  MemStore *ms = (MemStore *)st;
  int count = 0;
  for (int i = 0; i < STORE_CAP && count < max; i++)
    if (ms->clients[i].occupied &&
        (!domain_id || strcmp(ms->clients[i].domain_id, domain_id) == 0))
      out[count++] = ms->clients[i];
  qsort(out, (size_t)count, sizeof(*out), cmp_client);
  return count;
}

/* ---- Auth code operations ---- */

static const ForgoAuthStoreAuthCode *mem_find_auth_code(ForgoAuthStore *st,
                                                        const char *code) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreAuthCode *e = &ms->auth_codes[i];
    if (e->occupied && strcmp(e->code, code) == 0)
      return e;
  }
  return NULL;
}

static int mem_add_auth_code(ForgoAuthStore *st,
                             const ForgoAuthStoreAuthCode *a) {
  MemStore *ms = (MemStore *)st;
  time_t now = time(NULL);
  for (int i = 0; i < STORE_CAP; i++) {
    const ForgoAuthStoreAuthCode *e = &ms->auth_codes[i];
    if (e->occupied && (strcmp(e->code, a->code) == 0))
      return -1; /* duplicate */
  }
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreAuthCode *e = &ms->auth_codes[i];
    if (!e->occupied || e->expires_at < now) {
      *e = *a;
      e->occupied = 1;
      return 0;
    }
  }
  return -1; /* full */
}

static int mem_add_session(ForgoAuthStore *st, const ForgoAuthStoreSession *s);

static int mem_consume_auth_code(ForgoAuthStore *st, const char *code,
                                 const ForgoAuthStoreSession *next) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreAuthCode *e = &ms->auth_codes[i];
    if (e->occupied && !e->used && strcmp(e->code, code) == 0) {
      if (mem_add_session(st, next) != 0)
        return -1;
      e->used = 1;
      return 0;
    }
  }
  return 1;
}

/* ---- Device code operations ---- */

static const ForgoAuthStoreDeviceCode *mem_find_device_code(ForgoAuthStore *st,
                                                            const char *dc) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreDeviceCode *e = &ms->device_codes[i];
    if (e->occupied && strcmp(e->device_code, dc) == 0)
      return e;
  }
  return NULL;
}

static const ForgoAuthStoreDeviceCode *
mem_find_device_by_user_code(ForgoAuthStore *st, const char *uc) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreDeviceCode *e = &ms->device_codes[i];
    if (e->occupied && strcmp(e->user_code, uc) == 0)
      return e;
  }
  return NULL;
}

static int mem_add_device_code(ForgoAuthStore *st,
                               const ForgoAuthStoreDeviceCode *d) {
  MemStore *ms = (MemStore *)st;
  time_t now = time(NULL);
  for (int i = 0; i < STORE_CAP; i++) {
    const ForgoAuthStoreDeviceCode *e = &ms->device_codes[i];
    if (e->occupied && (strcmp(e->device_code, d->device_code) == 0 ||
                        strcmp(e->user_code, d->user_code) == 0))
      return -1; /* duplicate */
  }
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreDeviceCode *e = &ms->device_codes[i];
    if (!e->occupied || e->expires_at < now) {
      *e = *d;
      e->occupied = 1;
      return 0;
    }
  }
  return -1; /* full */
}

static int mem_set_device_poll(ForgoAuthStore *st, const char *dc,
                               time_t when) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreDeviceCode *e = &ms->device_codes[i];
    if (e->occupied && strcmp(e->device_code, dc) == 0) {
      e->last_poll = when;
      return 0;
    }
  }
  return -1;
}

static int mem_approve_device_code(ForgoAuthStore *st, const char *uc,
                                   const char *user_id, const char *scope) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreDeviceCode *e = &ms->device_codes[i];
    if (e->occupied && e->authorized == 0 && strcmp(e->user_code, uc) == 0) {
      e->authorized = 1;
      snprintf(e->user_id, sizeof(e->user_id), "%s", user_id);
      snprintf(e->scope, sizeof(e->scope), "%s", scope);
      return 0;
    }
  }
  return -1;
}

static int mem_deny_device_code(ForgoAuthStore *st, const char *uc) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreDeviceCode *e = &ms->device_codes[i];
    if (e->occupied && e->authorized == 0 && strcmp(e->user_code, uc) == 0) {
      e->authorized = -1;
      return 0;
    }
  }
  return -1;
}

static int mem_consume_device_code(ForgoAuthStore *st, const char *dc,
                                   const ForgoAuthStoreSession *next) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreDeviceCode *e = &ms->device_codes[i];
    if (e->occupied && e->authorized == 1 && strcmp(e->device_code, dc) == 0) {
      if (mem_add_session(st, next) != 0)
        return -1;
      memset(e, 0, sizeof(*e));
      return 0;
    }
  }
  return 1;
}

/* ---- Session operations ---- */

static const ForgoAuthStoreSession *
mem_find_session(ForgoAuthStore *st, const char *refresh_token) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreSession *e = &ms->sessions[i];
    if (e->occupied && strcmp(e->refresh_token, refresh_token) == 0)
      return e;
  }
  return NULL;
}

static int mem_add_session(ForgoAuthStore *st, const ForgoAuthStoreSession *s) {
  MemStore *ms = (MemStore *)st;
  time_t now = time(NULL);
  ForgoAuthStoreSession *slot = NULL;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreSession *e = &ms->sessions[i];
    if (e->occupied && strcmp(e->refresh_token, s->refresh_token) == 0)
      return -1; /* duplicate */
    /* A revoked one is kept while there is room: its reuse means something */
    int unused = !e->occupied || e->expires_at < now;
    if (unused && (!slot || (slot->occupied && slot->revoked)))
      slot = e;
    else if (e->revoked && !slot)
      slot = e;
  }
  if (!slot)
    return -1; /* full */
  *slot = *s;
  slot->occupied = 1;
  return 0;
}

static int mem_consume_session(ForgoAuthStore *st, const char *refresh_token,
                               const ForgoAuthStoreSession *next) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreSession *e = &ms->sessions[i];
    if (e->occupied && !e->revoked &&
        strcmp(e->refresh_token, refresh_token) == 0) {
      /* Revoked first: its slot may be the only one left for the next */
      e->revoked = 1;
      if (mem_add_session(st, next) != 0) {
        e->revoked = 0;
        return -1;
      }
      return 0;
    }
  }
  return 1;
}

static int mem_revoke_session_family(ForgoAuthStore *st,
                                     const char *session_id) {
  MemStore *ms = (MemStore *)st;
  int count = 0;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreSession *e = &ms->sessions[i];
    if (e->occupied && !e->revoked && strcmp(e->session_id, session_id) == 0) {
      e->revoked = 1;
      count++;
    }
  }
  return count;
}

static int mem_revoke_sessions_for_user(ForgoAuthStore *st,
                                        const char *user_id) {
  MemStore *ms = (MemStore *)st;
  int count = 0;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreSession *e = &ms->sessions[i];
    if (e->occupied && !e->revoked && strcmp(e->user_id, user_id) == 0) {
      e->revoked = 1;
      count++;
    }
    /* A used code stays: it tells when it comes back */
    if (!ms->auth_codes[i].used &&
        strcmp(ms->auth_codes[i].user_id, user_id) == 0)
      memset(&ms->auth_codes[i], 0, sizeof(ms->auth_codes[i]));
    if (strcmp(ms->device_codes[i].user_id, user_id) == 0)
      memset(&ms->device_codes[i], 0, sizeof(ms->device_codes[i]));
  }
  return count;
}

static int mem_revoke_session(ForgoAuthStore *st, const char *refresh_token) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreSession *e = &ms->sessions[i];
    if (e->occupied && strcmp(e->refresh_token, refresh_token) == 0) {
      e->revoked = 1;
      return 0;
    }
  }
  return -1;
}

/* ---- Token revocation operations ---- */

static int mem_add_revoked_token(ForgoAuthStore *st, const char *jti,
                                 time_t expires_at) {
  MemStore *ms = (MemStore *)st;
  time_t now = time(NULL);
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreRevokedToken *e = &ms->revoked_tokens[i];
    if (!e->occupied || e->expires_at < now) {
      memset(e, 0, sizeof(*e));
      e->occupied = 1;
      snprintf(e->jti, sizeof(e->jti), "%s", jti);
      e->expires_at = expires_at;
      return 0;
    }
  }
  return -1; /* full */
}

static int mem_is_token_revoked(ForgoAuthStore *st, const char *jti) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreRevokedToken *e = &ms->revoked_tokens[i];
    if (e->occupied && strcmp(e->jti, jti) == 0)
      return 1; /* revoked */
  }
  return 0; /* not revoked */
}

/* ---- User operations ---- */

static const ForgoAuthStoreUser *mem_find_user(ForgoAuthStore *st,
                                               const char *user_id) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUser *e = &ms->users[i];
    if (e->occupied && strcmp(e->user_id, user_id) == 0)
      return e;
  }
  return NULL;
}

static const ForgoAuthStoreUser *
mem_find_user_by_username(ForgoAuthStore *st, const char *username) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUser *e = &ms->users[i];
    if (e->occupied && strcmp(e->username, username) == 0)
      return e;
  }
  return NULL;
}

static const ForgoAuthStoreUser *
mem_find_user_by_email_hash(ForgoAuthStore *st, const uint8_t hash[32]) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUser *e = &ms->users[i];
    if (e->occupied && e->has_email && e->email_verified &&
        memcmp(e->email_hash, hash, 32) == 0)
      return e;
  }
  return NULL;
}

/* Whether somebody else has verified this address */
static int is_others(ForgoAuthStore *st, const char *user_id,
                     const uint8_t hash[32]) {
  const ForgoAuthStoreUser *u = mem_find_user_by_email_hash(st, hash);
  return u && strcmp(u->user_id, user_id) != 0;
}

static int mem_add_user(ForgoAuthStore *st, const ForgoAuthStoreUser *u) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    const ForgoAuthStoreUser *e = &ms->users[i];
    if (e->occupied && (strcmp(e->user_id, u->user_id) == 0 ||
                        strcmp(e->username, u->username) == 0))
      return -1; /* duplicate */
  }
  if (u->has_email && u->email_verified &&
      is_others(st, u->user_id, u->email_hash))
    return -1;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUser *e = &ms->users[i];
    if (!e->occupied) {
      *e = *u;
      e->occupied = 1;
      return 0;
    }
  }
  return -1; /* full */
}

static int mem_set_user_display_name(ForgoAuthStore *st, const char *user_id,
                                     const char *display_name) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUser *e = &ms->users[i];
    if (e->occupied && strcmp(e->user_id, user_id) == 0) {
      snprintf(e->display_name, sizeof(e->display_name), "%s", display_name);
      return 0;
    }
  }
  return -1;
}

static int mem_set_user_username(ForgoAuthStore *st, const char *user_id,
                                 const char *username) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreUser *saved = NULL;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUser *e = &ms->users[i];
    if (!e->occupied)
      continue;
    if (strcmp(e->user_id, user_id) == 0)
      saved = e;
    else if (strcmp(e->username, username) == 0)
      return -1; /* duplicate */
  }
  if (!saved)
    return -1;
  snprintf(saved->username, sizeof(saved->username), "%s", username);
  return 0;
}

static int mem_set_user_status(ForgoAuthStore *st, const char *user_id,
                               int from, int to) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUser *e = &ms->users[i];
    if (e->occupied && strcmp(e->user_id, user_id) == 0 &&
        (from == -1 || e->status == from)) {
      e->status = to;
      return 0;
    }
  }
  return -1;
}

static int mem_set_user_email(ForgoAuthStore *st, const ForgoAuthStoreUser *u) {
  MemStore *ms = (MemStore *)st;
  if (u->has_email && u->email_verified &&
      is_others(st, u->user_id, u->email_hash))
    return -1;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUser *e = &ms->users[i];
    if (e->occupied && strcmp(e->user_id, u->user_id) == 0) {
      memcpy(e->email_hash, u->email_hash, sizeof(e->email_hash));
      memcpy(e->email_enc, u->email_enc, sizeof(e->email_enc));
      memcpy(e->email_nonce, u->email_nonce, sizeof(e->email_nonce));
      memcpy(e->email_tag, u->email_tag, sizeof(e->email_tag));
      e->email_enc_len = u->email_enc_len;
      e->has_email = u->has_email;
      e->email_verified = u->email_verified;
      return 0;
    }
  }
  return -1;
}

static int mem_set_email_verified(ForgoAuthStore *st, const char *user_id,
                                  const uint8_t *email_hash, int verified) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUser *e = &ms->users[i];
    if (e->occupied && strcmp(e->user_id, user_id) == 0 &&
        (!email_hash || memcmp(e->email_hash, email_hash, 32) == 0)) {
      if (verified && e->has_email && is_others(st, user_id, e->email_hash))
        return -1;
      e->email_verified = verified;
      return 0;
    }
  }
  return -1;
}

static int mem_set_user_totp(ForgoAuthStore *st, const ForgoAuthStoreUser *u) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUser *e = &ms->users[i];
    if (e->occupied && strcmp(e->user_id, u->user_id) == 0) {
      memcpy(e->totp_secret_enc, u->totp_secret_enc,
             sizeof(e->totp_secret_enc));
      memcpy(e->totp_nonce, u->totp_nonce, sizeof(e->totp_nonce));
      memcpy(e->totp_tag, u->totp_tag, sizeof(e->totp_tag));
      memcpy(e->recovery_codes_enc, u->recovery_codes_enc,
             sizeof(e->recovery_codes_enc));
      memcpy(e->recovery_nonce, u->recovery_nonce, sizeof(e->recovery_nonce));
      memcpy(e->recovery_tag, u->recovery_tag, sizeof(e->recovery_tag));
      e->totp_secret_enc_len = u->totp_secret_enc_len;
      e->recovery_codes_enc_len = u->recovery_codes_enc_len;
      e->recovery_used_mask = 0;
      if (e->totp_last_step < u->totp_last_step)
        e->totp_last_step = u->totp_last_step;
      if (e->status == FORGO_AUTH_STORE_USER_SETUP_REQUIRED ||
          e->status == FORGO_AUTH_STORE_USER_EMAIL_UNVERIFIED)
        e->status = FORGO_AUTH_STORE_USER_ACTIVE;
      return 0;
    }
  }
  return -1;
}

/* The number of the record of a place, or -1 */
static int failures_from(const MemStore *ms, const char *user_id,
                         const char *place) {
  for (int i = 0; i < STORE_CAP; i++)
    if (strcmp(ms->login_failures[i].user_id, user_id) == 0 &&
        strcmp(ms->login_failures[i].place, place) == 0)
      return i;
  return -1;
}

static int mem_count_login_failure(ForgoAuthStore *st, const char *user_id,
                                   const char *place, int max, time_t now) {
  MemStore *ms = (MemStore *)st;
  int n = failures_from(ms, user_id, place);
  if (n < 0 || ms->login_failures[n].last_at < now - 2592000) {
    /* The oldest makes room: an empty one, if there is one */
    for (int i = n < 0 ? 0 : STORE_CAP; i < STORE_CAP; i++)
      if (n < 0 ||
          ms->login_failures[i].last_at < ms->login_failures[n].last_at)
        n = i;
    memset(&ms->login_failures[n], 0, sizeof(ms->login_failures[n]));
    snprintf(ms->login_failures[n].user_id,
             sizeof(ms->login_failures[n].user_id), "%s", user_id);
    snprintf(ms->login_failures[n].place, sizeof(ms->login_failures[n].place),
             "%s", place);
  }
  ms->login_failures[n].last_at = now;
  if (++ms->login_failures[n].attempts >= max) {
    int locks = ms->login_failures[n].locks++;
    ms->login_failures[n].attempts = 0;
    ms->login_failures[n].locked_until =
        now + (locks >= 8 ? 86400 : 300 << locks);
  }
  return 0;
}

static int mem_is_login_locked(ForgoAuthStore *st, const char *user_id,
                               const char *place, time_t now) {
  MemStore *ms = (MemStore *)st;
  int n = failures_from(ms, user_id, place);
  return n >= 0 && ms->login_failures[n].locked_until > now;
}

static int mem_clear_login_failures(ForgoAuthStore *st, const char *user_id,
                                    const char *place) {
  MemStore *ms = (MemStore *)st;
  int n = failures_from(ms, user_id, place);
  if (n >= 0)
    memset(&ms->login_failures[n], 0, sizeof(ms->login_failures[n]));
  return 0;
}

static int mem_use_totp_step(ForgoAuthStore *st, const char *user_id,
                             uint64_t step) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUser *e = &ms->users[i];
    if (e->occupied && strcmp(e->user_id, user_id) == 0) {
      if (e->totp_last_step >= step)
        return -1; /* used already */
      e->totp_last_step = step;
      return 0;
    }
  }
  return -1;
}

static int mem_use_recovery_code(ForgoAuthStore *st, const char *user_id,
                                 int index, int new_status) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUser *e = &ms->users[i];
    if (e->occupied && strcmp(e->user_id, user_id) == 0) {
      uint16_t bit = (uint16_t)(1u << index);
      if (e->recovery_used_mask & bit)
        return -1; /* used already */
      if (e->status == FORGO_AUTH_STORE_USER_PENDING ||
          e->status == FORGO_AUTH_STORE_USER_DISABLED)
        return -1;
      e->recovery_used_mask |= bit;
      e->status = new_status;
      for (int j = 0; j < STORE_CAP; j++)
        if (strcmp(ms->user_sessions[j].user_id, user_id) == 0)
          memset(&ms->user_sessions[j], 0, sizeof(ms->user_sessions[j]));
      mem_revoke_sessions_for_user(st, user_id);
      return 0;
    }
  }
  return -1;
}

static int mem_list_users(ForgoAuthStore *st, ForgoAuthStoreUser *out,
                          int max) {
  MemStore *ms = (MemStore *)st;
  int count = 0;
  for (int i = 0; i < STORE_CAP && count < max; i++) {
    if (ms->users[i].occupied) {
      out[count++] = ms->users[i];
    }
  }
  return count;
}

static int mem_next_user_id(ForgoAuthStore *st, const char *after, char *out,
                            size_t cap) {
  MemStore *ms = (MemStore *)st;
  const char *next = NULL;
  for (int i = 0; i < STORE_CAP; i++) {
    const ForgoAuthStoreUser *e = &ms->users[i];
    if (e->occupied && strcmp(e->user_id, after) > 0 &&
        (!next || strcmp(e->user_id, next) < 0))
      next = e->user_id;
  }
  snprintf(out, cap, "%s", next ? next : "");
  return next != NULL;
}

static int mem_reseal_user(ForgoAuthStore *st, const ForgoAuthStoreUser *before,
                           const ForgoAuthStoreUser *now) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUser *e = &ms->users[i];
    if (!e->occupied || strcmp(e->user_id, before->user_id) != 0)
      continue;
    if (memcmp(e->email_nonce, before->email_nonce, 12) != 0 ||
        memcmp(e->totp_nonce, before->totp_nonce, 12) != 0 ||
        memcmp(e->recovery_nonce, before->recovery_nonce, 12) != 0)
      return -1;
#define COPY(f) memcpy(&e->f, &now->f, sizeof(e->f))
    COPY(email_hash);
    COPY(email_enc);
    COPY(email_enc_len);
    COPY(email_nonce);
    COPY(email_tag);
    COPY(totp_secret_enc);
    COPY(totp_secret_enc_len);
    COPY(totp_nonce);
    COPY(totp_tag);
    COPY(recovery_codes_enc);
    COPY(recovery_codes_enc_len);
    COPY(recovery_nonce);
    COPY(recovery_tag);
#undef COPY
    return 0;
  }
  return -1;
}

static int mem_get_setting(ForgoAuthStore *st, const char *name, char *out,
                           size_t cap) {
  MemStore *ms = (MemStore *)st;
  out[0] = '\0';
  for (int i = 0; i < MAX_SETTINGS; i++)
    if (strcmp(ms->settings[i].name, name) == 0) {
      snprintf(out, cap, "%s", ms->settings[i].value);
      return 1;
    }
  return 0;
}

static int mem_set_setting(ForgoAuthStore *st, const char *name,
                           const char *value, const char *before) {
  MemStore *ms = (MemStore *)st;
  char now[FORGO_AUTH_STORE_MAX_SETTING];
  int found = mem_get_setting(st, name, now, sizeof(now));
  if (strcmp(now, before) != 0 || strlen(value) >= sizeof(now) ||
      strlen(name) >= sizeof(ms->settings[0].name))
    return -1;
  for (int i = 0; i < MAX_SETTINGS; i++)
    if (strcmp(ms->settings[i].name, found ? name : "") == 0) {
      snprintf(ms->settings[i].name, sizeof(ms->settings[i].name), "%s",
               value[0] ? name : "");
      snprintf(ms->settings[i].value, sizeof(ms->settings[i].value), "%s",
               value);
      return 0;
    }
  return -1;
}

static int mem_next_setting(ForgoAuthStore *st, const char *prefix,
                            const char *after, char *out, size_t cap) {
  MemStore *ms = (MemStore *)st;
  const char *next = NULL;
  for (int i = 0; i < MAX_SETTINGS; i++) {
    const char *name = ms->settings[i].name;
    if (name[0] && strncmp(name, prefix, strlen(prefix)) == 0 &&
        strcmp(name, after) > 0 && (!next || strcmp(name, next) < 0))
      next = name;
  }
  snprintf(out, cap, "%s", next ? next : "");
  return next != NULL;
}

static int mem_remove_user(ForgoAuthStore *st, const char *user_id) {
  MemStore *ms = (MemStore *)st;
  int found = 0;
  for (int i = 0; i < STORE_CAP; i++) {
    if (ms->users[i].occupied && strcmp(ms->users[i].user_id, user_id) == 0) {
      memset(&ms->users[i], 0, sizeof(ms->users[i]));
      found = 1;
    }
  }
  if (!found)
    return -1;
  for (int i = 0; i < STORE_CAP; i++) {
    if (strcmp(ms->user_sessions[i].user_id, user_id) == 0)
      memset(&ms->user_sessions[i], 0, sizeof(ms->user_sessions[i]));
    if (strcmp(ms->sessions[i].user_id, user_id) == 0)
      memset(&ms->sessions[i], 0, sizeof(ms->sessions[i]));
    if (strcmp(ms->user_roles[i].user_id, user_id) == 0)
      memset(&ms->user_roles[i], 0, sizeof(ms->user_roles[i]));
    if (strcmp(ms->email_codes[i].user_id, user_id) == 0)
      memset(&ms->email_codes[i], 0, sizeof(ms->email_codes[i]));
    if (strcmp(ms->auth_codes[i].user_id, user_id) == 0)
      memset(&ms->auth_codes[i], 0, sizeof(ms->auth_codes[i]));
    if (strcmp(ms->device_codes[i].user_id, user_id) == 0)
      memset(&ms->device_codes[i], 0, sizeof(ms->device_codes[i]));
    if (strcmp(ms->login_failures[i].user_id, user_id) == 0)
      memset(&ms->login_failures[i], 0, sizeof(ms->login_failures[i]));
  }
  return 0;
}

/* ---- Email code operations ---- */

static ForgoAuthStoreEmailCode *
email_code_slot(ForgoAuthStore *st, const char *user_id, const char *purpose) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreEmailCode *e = &ms->email_codes[i];
    if (e->nonce[0] && strcmp(e->user_id, user_id) == 0 &&
        strcmp(e->purpose, purpose) == 0)
      return e;
  }
  return NULL;
}

static int mem_add_email_code(ForgoAuthStore *st,
                              const ForgoAuthStoreEmailCode *c,
                              time_t renew_until) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreEmailCode *e = email_code_slot(st, c->user_id, c->purpose);
  if (e && !e->used && e->expires_at > renew_until)
    return -1;
  time_t now = time(NULL);
  for (int i = 0; i < STORE_CAP && !e; i++)
    if (!ms->email_codes[i].nonce[0] || ms->email_codes[i].expires_at < now)
      e = &ms->email_codes[i];
  if (!e)
    return -1; /* full */
  *e = *c;
  return 0;
}

static const ForgoAuthStoreEmailCode *mem_find_email_code(ForgoAuthStore *st,
                                                          const char *user_id,
                                                          const char *purpose) {
  return email_code_slot(st, user_id, purpose);
}

static int mem_take_email_send(ForgoAuthStore *st, const char *user_id,
                               const char *purpose, time_t now, int gap) {
  ForgoAuthStoreEmailCode *e = email_code_slot(st, user_id, purpose);
  if (!e || e->sent_at > now - gap)
    return -1;
  e->sent_at = now;
  return 0;
}

static int mem_use_email_code(ForgoAuthStore *st, const char *user_id,
                              const char *purpose, const char *nonce) {
  ForgoAuthStoreEmailCode *e = email_code_slot(st, user_id, purpose);
  if (!e || e->used || strcmp(e->nonce, nonce) != 0)
    return -1;
  e->used = 1;
  return 0;
}

/* ---- User session operations ---- */

static const ForgoAuthStoreUserSession *
mem_find_user_session(ForgoAuthStore *st, const char *sid) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUserSession *e = &ms->user_sessions[i];
    if (e->occupied && strcmp(e->session_id, sid) == 0)
      return e;
  }
  return NULL;
}

static int mem_add_user_session(ForgoAuthStore *st,
                                const ForgoAuthStoreUserSession *s) {
  MemStore *ms = (MemStore *)st;
  time_t now = time(NULL);
  for (int i = 0; i < STORE_CAP; i++) {
    const ForgoAuthStoreUserSession *e = &ms->user_sessions[i];
    if (e->occupied && (strcmp(e->session_id, s->session_id) == 0))
      return -1; /* duplicate */
  }
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUserSession *e = &ms->user_sessions[i];
    if (!e->occupied || e->expires_at < now) {
      *e = *s;
      e->occupied = 1;
      return 0;
    }
  }
  return -1; /* full */
}

static int mem_set_session_totp(ForgoAuthStore *st, const char *session_id,
                                const char *pending_totp_hex) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUserSession *e = &ms->user_sessions[i];
    if (e->occupied && strcmp(e->session_id, session_id) == 0) {
      snprintf(e->pending_totp_hex, sizeof(e->pending_totp_hex), "%s",
               pending_totp_hex);
      return 0;
    }
  }
  return -1;
}

static int mem_revoke_user_session(ForgoAuthStore *st, const char *sid) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUserSession *e = &ms->user_sessions[i];
    if (e->occupied && strcmp(e->session_id, sid) == 0) {
      memset(e, 0, sizeof(*e));
      return 0;
    }
  }
  return -1;
}

static int mem_revoke_user_sessions_for_user(ForgoAuthStore *st,
                                             const char *user_id) {
  MemStore *ms = (MemStore *)st;
  int count = 0;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUserSession *e = &ms->user_sessions[i];
    if (e->occupied && strcmp(e->user_id, user_id) == 0) {
      memset(e, 0, sizeof(*e));
      count++;
    }
  }
  return count;
}

static int mem_list_user_sessions(ForgoAuthStore *st, const char *user_id,
                                  ForgoAuthStoreUserSession *out, int max) {
  MemStore *ms = (MemStore *)st;
  int count = 0;
  time_t now = time(NULL);
  for (int i = 0; i < STORE_CAP && count < max; i++) {
    ForgoAuthStoreUserSession *e = &ms->user_sessions[i];
    if (e->occupied && strcmp(e->user_id, user_id) == 0 &&
        e->expires_at > now) {
      out[count++] = *e;
    }
  }
  return count;
}

/* ---- Invite operations ---- */

static const ForgoAuthStoreInvite *mem_find_invite(ForgoAuthStore *st,
                                                   const char *code) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreInvite *e = &ms->invites[i];
    if (e->occupied && strcmp(e->code, code) == 0)
      return e;
  }
  return NULL;
}

static ForgoAuthStoreReservedUsername *reserved_slot(MemStore *ms,
                                                     const char *username) {
  for (int i = 0; i < STORE_CAP; i++)
    if (ms->reserved_usernames[i].occupied &&
        strcmp(ms->reserved_usernames[i].username, username) == 0)
      return &ms->reserved_usernames[i];
  return NULL;
}

static int mem_add_reserved_username(ForgoAuthStore *st,
                                     const ForgoAuthStoreReservedUsername *r);

static int mem_add_invite(ForgoAuthStore *st, const ForgoAuthStoreInvite *inv) {
  MemStore *ms = (MemStore *)st;
  time_t now = time(NULL);
  ForgoAuthStoreInvite *slot = NULL;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreInvite *e = &ms->invites[i];
    if (e->occupied && (strcmp(e->code, inv->code) == 0))
      return -1; /* duplicate */
    if (inv->reserved_username[0] && e->occupied && !e->used &&
        e->expires_at >= now &&
        strcmp(e->reserved_username, inv->reserved_username) == 0)
      return 1; /* one name, one invite */
    if (!slot && (!e->occupied || e->expires_at < now))
      slot = e;
  }
  if (!slot)
    return -1; /* full */
  if (inv->reserved_username[0]) {
    ForgoAuthStoreReservedUsername *r =
        reserved_slot(ms, inv->reserved_username);
    ForgoAuthStoreReservedUsername new = {.created_at = now};
    snprintf(new.username, sizeof(new.username), "%s", inv->reserved_username);
    snprintf(new.reason, sizeof(new.reason), "%s", FORGO_AUTH_STORE_FOR_INVITE);
    snprintf(new.invite_code, sizeof(new.invite_code), "%s", inv->code);
    if (r)
      memcpy(r->invite_code, new.invite_code, sizeof(r->invite_code));
    else if (mem_add_reserved_username(st, &new) != 0)
      return -1;
  }
  *slot = *inv;
  slot->occupied = 1;
  return 0;
}

static int mem_remove_reserved_username(ForgoAuthStore *st,
                                        const char *username);

static int mem_redeem_invite(ForgoAuthStore *st, const char *code, time_t now,
                             const ForgoAuthStoreUser *u) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreInvite *e = &ms->invites[i];
    if (e->occupied && !e->used && e->expires_at >= now &&
        strcmp(e->code, code) == 0) {
      if (mem_add_user(st, u) != 0)
        return -1;
      e->used = 1;
      if (strcmp(e->reserved_username, u->username) == 0)
        mem_remove_reserved_username(st, u->username);
      return 0;
    }
  }
  return 1;
}

static int mem_list_invites(ForgoAuthStore *st, ForgoAuthStoreInvite *out,
                            int max) {
  MemStore *ms = (MemStore *)st;
  int count = 0;
  for (int i = 0; i < STORE_CAP && count < max; i++) {
    if (ms->invites[i].occupied) {
      out[count++] = ms->invites[i];
    }
  }
  return count;
}

static int mem_remove_invite(ForgoAuthStore *st, const char *code) {
  MemStore *ms = (MemStore *)st;
  int found = 0;
  for (int i = 0; i < STORE_CAP; i++)
    if (ms->invites[i].occupied && strcmp(ms->invites[i].code, code) == 0) {
      memset(&ms->invites[i], 0, sizeof(ms->invites[i]));
      found = 1;
    }
  for (int i = 0; found && i < STORE_CAP; i++) {
    ForgoAuthStoreReservedUsername *r = &ms->reserved_usernames[i];
    if (!r->occupied || strcmp(r->invite_code, code) != 0)
      continue;
    r->invite_code[0] = '\0';
    if (strcmp(r->reason, FORGO_AUTH_STORE_FOR_INVITE) == 0)
      memset(r, 0, sizeof(*r));
  }
  return found ? 0 : -1;
}

/* ---- Reserved username operations ---- */

static const ForgoAuthStoreReservedUsername *
mem_find_reserved_username(ForgoAuthStore *st, const char *username) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreReservedUsername *e = &ms->reserved_usernames[i];
    if (e->occupied && strcmp(e->username, username) == 0)
      return e;
  }
  return NULL;
}

static int mem_add_reserved_username(ForgoAuthStore *st,
                                     const ForgoAuthStoreReservedUsername *r) {
  MemStore *ms = (MemStore *)st;
  /* Check for duplicate */
  for (int i = 0; i < STORE_CAP; i++) {
    if (ms->reserved_usernames[i].occupied &&
        strcmp(ms->reserved_usernames[i].username, r->username) == 0)
      return -1;
  }
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreReservedUsername *e = &ms->reserved_usernames[i];
    if (!e->occupied) {
      *e = *r;
      e->occupied = 1;
      return 0;
    }
  }
  return -1;
}

static int mem_remove_reserved_username(ForgoAuthStore *st,
                                        const char *username) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreReservedUsername *r = reserved_slot(ms, username);
  if (!r)
    return -1;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreInvite *e = &ms->invites[i];
    if (e->occupied && !e->used && strcmp(e->reserved_username, username) == 0)
      e->reserved_username[0] = '\0';
  }
  memset(r, 0, sizeof(*r)); /* last: username may be in it */
  return 0;
}

static int mem_list_reserved_usernames(ForgoAuthStore *st,
                                       ForgoAuthStoreReservedUsername *out,
                                       int max) {
  MemStore *ms = (MemStore *)st;
  int count = 0;
  for (int i = 0; i < STORE_CAP && count < max; i++) {
    if (ms->reserved_usernames[i].occupied) {
      out[count++] = ms->reserved_usernames[i];
    }
  }
  return count;
}

/* ---- Blocked username operations ---- */

static const ForgoAuthStoreBlockedUsername *
mem_find_blocked_username(ForgoAuthStore *st, const char *username) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreBlockedUsername *e = &ms->blocked_usernames[i];
    if (e->occupied && strcmp(e->username, username) == 0)
      return e;
  }
  return NULL;
}

static int mem_add_blocked_username(ForgoAuthStore *st,
                                    const ForgoAuthStoreBlockedUsername *b) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    if (ms->blocked_usernames[i].occupied &&
        strcmp(ms->blocked_usernames[i].username, b->username) == 0)
      return -1;
  }
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreBlockedUsername *e = &ms->blocked_usernames[i];
    if (!e->occupied) {
      *e = *b;
      e->occupied = 1;
      return 0;
    }
  }
  return -1;
}

static int mem_remove_blocked_username(ForgoAuthStore *st,
                                       const char *username) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreBlockedUsername *e = &ms->blocked_usernames[i];
    if (e->occupied && strcmp(e->username, username) == 0) {
      memset(e, 0, sizeof(*e));
      return 0;
    }
  }
  return -1;
}

static int mem_list_blocked_usernames(ForgoAuthStore *st,
                                      ForgoAuthStoreBlockedUsername *out,
                                      int max) {
  MemStore *ms = (MemStore *)st;
  int count = 0;
  for (int i = 0; i < STORE_CAP && count < max; i++) {
    if (ms->blocked_usernames[i].occupied) {
      out[count++] = ms->blocked_usernames[i];
    }
  }
  return count;
}

/* ---- Audit event operations ---- */

static int mem_add_audit_event(ForgoAuthStore *st,
                               const ForgoAuthStoreAuditEvent *ev) {
  MemStore *ms = (MemStore *)st;
  int idx = ms->audit_head;
  ForgoAuthStoreAuditEvent *e = &ms->audit_events[idx];
  *e = *ev;
  e->occupied = 1;
  e->seq = idx;
  if (!e->timestamp)
    e->timestamp = time(NULL);
  ms->audit_head = (ms->audit_head + 1) % STORE_CAP;
  if (ms->audit_count < STORE_CAP)
    ms->audit_count++;
  return 0;
}

static int mem_list_audit_events(ForgoAuthStore *st,
                                 const ForgoAuthStoreAuditFilter *f,
                                 ForgoAuthStoreAuditEvent *out, int max) {
  MemStore *ms = (MemStore *)st;
  int count = 0;
  for (int i = 0; i < ms->audit_count && count < max; i++) {
    int idx = (ms->audit_head - 1 - i + STORE_CAP) % STORE_CAP;
    ForgoAuthStoreAuditEvent *e = &ms->audit_events[idx];
    if (!e->occupied)
      continue;
    if (f) {
      if (f->event_prefix && f->event_prefix[0] &&
          !matches_event_prefix(e->event, f->event_prefix))
        continue;
      if (f->since > 0 && e->timestamp < f->since)
        continue;
      if (f->severity >= 0 && e->severity != f->severity)
        continue;
    }
    out[count] = *e;
    out[count].seq = idx;
    count++;
  }
  return count;
}

static int mem_count_audit_events(ForgoAuthStore *st, const char *event_prefix,
                                  time_t since) {
  MemStore *ms = (MemStore *)st;
  int count = 0;
  for (int i = 0; i < ms->audit_count; i++) {
    int idx = (ms->audit_head - 1 - i + STORE_CAP) % STORE_CAP;
    ForgoAuthStoreAuditEvent *e = &ms->audit_events[idx];
    if (!e->occupied)
      continue;
    if (event_prefix && event_prefix[0] &&
        !matches_event_prefix(e->event, event_prefix))
      continue;
    if (since > 0 && e->timestamp < since)
      continue;
    count++;
  }
  return count;
}

static int mem_is_family_active(ForgoAuthStore *st, const char *session_id) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++)
    if (ms->sessions[i].occupied && !ms->sessions[i].revoked &&
        strcmp(ms->sessions[i].session_id, session_id) == 0)
      return 1;
  return 0;
}

/* ---- Domain operations ---- */

static ForgoAuthStoreDomain *domain_slot(ForgoAuthStore *st, const char *id) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < MAX_DOMAINS; i++)
    if (ms->domains[i].occupied && strcmp(ms->domains[i].domain_id, id) == 0)
      return &ms->domains[i];
  return NULL;
}

static const ForgoAuthStoreDomain *mem_find_domain(ForgoAuthStore *st,
                                                   const char *domain_id) {
  return domain_slot(st, domain_id);
}

static int mem_put_domain(ForgoAuthStore *st, const ForgoAuthStoreDomain *d) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreDomain *e = domain_slot(st, d->domain_id);
  if ((e ? e->version : 0) != d->version)
    return 1;
  for (int i = 0; !e && i < MAX_DOMAINS; i++)
    if (!ms->domains[i].occupied)
      e = &ms->domains[i];
  if (!e)
    return -1; /* full */
  *e = *d;
  e->occupied = 1;
  e->version = d->version + 1;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUserRole *r = &ms->user_roles[i];
    if (r->occupied && strcmp(r->domain_id, d->domain_id) == 0 &&
        !forgo_auth_store_find_role(d, r->role_name))
      memset(r, 0, sizeof(*r));
  }
  return 0;
}

static int cmp_domain(const void *a, const void *b) {
  return strcmp(((const ForgoAuthStoreDomain *)a)->domain_id,
                ((const ForgoAuthStoreDomain *)b)->domain_id);
}

static int mem_list_domains(ForgoAuthStore *st, ForgoAuthStoreDomain *out,
                            int max) {
  MemStore *ms = (MemStore *)st;
  int count = 0;
  for (int i = 0; i < MAX_DOMAINS && count < max; i++)
    if (ms->domains[i].occupied)
      out[count++] = ms->domains[i];
  qsort(out, (size_t)count, sizeof(*out), cmp_domain);
  return count;
}

static int mem_remove_domain(ForgoAuthStore *st, const char *domain_id,
                             ForgoAuthStoreRemoved *removed) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreDomain *d = domain_slot(st, domain_id);
  if (!d)
    return -1;
  ForgoAuthStoreRemoved n = {0, 0};
  for (int i = 0; i < STORE_CAP; i++) {
    if (ms->clients[i].occupied &&
        strcmp(ms->clients[i].domain_id, domain_id) == 0) {
      mem_remove_client(st, ms->clients[i].client_id);
      n.clients++;
    }
    if (ms->user_roles[i].occupied &&
        strcmp(ms->user_roles[i].domain_id, domain_id) == 0) {
      memset(&ms->user_roles[i], 0, sizeof(ms->user_roles[i]));
      n.user_roles++;
    }
  }
  memset(d, 0, sizeof(*d));
  if (removed)
    *removed = n;
  return 0;
}

/* ---- User role operations ---- */

/* NULL stands for any */
static int is_role(const ForgoAuthStoreUserRole *e, const char *user_id,
                   const char *domain_id, const char *role_name) {
  return e->occupied && (!user_id || strcmp(e->user_id, user_id) == 0) &&
         (!domain_id || strcmp(e->domain_id, domain_id) == 0) &&
         (!role_name || strcmp(e->role_name, role_name) == 0);
}

static int mem_add_user_role(ForgoAuthStore *st, const char *user_id,
                             const char *domain_id, const char *role_name) {
  MemStore *ms = (MemStore *)st;
  for (int i = 0; i < STORE_CAP; i++)
    if (is_role(&ms->user_roles[i], user_id, domain_id, role_name))
      return 1;
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUserRole *e = &ms->user_roles[i];
    if (e->occupied)
      continue;
    e->occupied = 1;
    snprintf(e->user_id, sizeof(e->user_id), "%s", user_id);
    snprintf(e->domain_id, sizeof(e->domain_id), "%s", domain_id);
    snprintf(e->role_name, sizeof(e->role_name), "%s", role_name);
    e->assigned_at = time(NULL);
    return 0;
  }
  return -1;
}

static int remove_roles(ForgoAuthStore *st, const char *user_id,
                        const char *domain_id, const char *role_name) {
  MemStore *ms = (MemStore *)st;
  int count = 0;
  for (int i = 0; i < STORE_CAP; i++)
    if (is_role(&ms->user_roles[i], user_id, domain_id, role_name)) {
      memset(&ms->user_roles[i], 0, sizeof(ms->user_roles[i]));
      count++;
    }
  return count;
}

static int mem_remove_user_role(ForgoAuthStore *st, const char *user_id,
                                const char *domain_id, const char *role_name) {
  return remove_roles(st, user_id, domain_id, role_name) == 1 ? 0 : -1;
}


static int cmp_user_role(const void *a, const void *b) {
  const ForgoAuthStoreUserRole *x = a, *y = b;
  int r = strcmp(x->user_id, y->user_id);
  if (r == 0)
    r = strcmp(x->domain_id, y->domain_id);
  return r ? r : strcmp(x->role_name, y->role_name);
}

static int mem_list_user_roles(ForgoAuthStore *st, const char *user_id,
                               const char *domain_id,
                               ForgoAuthStoreUserRole *out, int max) {
  MemStore *ms = (MemStore *)st;
  int count = 0;
  for (int i = 0; i < STORE_CAP && count < max; i++)
    if (is_role(&ms->user_roles[i], user_id, domain_id, NULL))
      out[count++] = ms->user_roles[i];
  qsort(out, (size_t)count, sizeof(*out), cmp_user_role);
  return count;
}

/* ---- Paginated list operations ---- */

static int ci_contains(const char *haystack, const char *needle) {
  if (!needle || !needle[0])
    return 1;
  size_t nlen = strlen(needle);
  for (const char *p = haystack; *p; p++) {
    if (strncasecmp(p, needle, nlen) == 0)
      return 1;
  }
  return 0;
}

/* Check if event matches a prefix filter (supports comma-separated prefixes) */
static int matches_event_prefix(const char *event, const char *prefix) {
  int any = 0; /* without a prefix, everything matches */
  for (const char *p = prefix; p && *p;) {
    p += strspn(p, ",");
    size_t len = strcspn(p, ",");
    if (len > 0 && strncmp(event, p, len) == 0)
      return 1;
    any |= len > 0;
    p += len;
  }
  return !any;
}

/* Check if int value appears in a comma-separated string (e.g. "0,1,3") */
static int str_in_csv(const char *val, const char *csv) {
  int any = 0; /* without a word, everything matches */
  for (const char *p = csv; p && *p;) {
    p += strspn(p, ", ");
    size_t len = strcspn(p, ",");
    if (len > 0 && strlen(val) == len && strncmp(p, val, len) == 0)
      return 1;
    any |= len > 0;
    p += len;
  }
  return !any;
}

static int int_in_csv(int val, const char *csv) {
  char text[12];
  snprintf(text, sizeof(text), "%d", val);
  return str_in_csv(text, csv);
}

static const char *s_sort_col;
static int s_sort_dir;
static int s_audit_head;

/* ---- User list comparator ---- */

/* Equal ones always come in the same order: that of their places. Else a page
   could repeat one, and another be on none. */
static int sorted(int r, const void *a, const void *b) {
  const char *x = *(const char *const *)a, *y = *(const char *const *)b;
  if (r == 0)
    r = (x > y) - (x < y);
  return s_sort_dir == FORGO_AUTH_STORE_SORT_DESC ? -r : r;
}

static int cmp_user_ptr(const void *a, const void *b) {
  const ForgoAuthStoreUser *ua = *(const ForgoAuthStoreUser *const *)a;
  const ForgoAuthStoreUser *ub = *(const ForgoAuthStoreUser *const *)b;
  int r = 0;
  if (!s_sort_col || strcmp(s_sort_col, "created_at") == 0) {
    r = (ua->created_at > ub->created_at) - (ua->created_at < ub->created_at);
  } else if (strcmp(s_sort_col, "username") == 0) {
    r = strcmp(ua->username, ub->username);
  } else if (strcmp(s_sort_col, "display_name") == 0) {
    r = strcmp(ua->display_name, ub->display_name);
  } else if (strcmp(s_sort_col, "status") == 0) {
    r = ua->status - ub->status;
  } else {
    r = (ua->created_at > ub->created_at) - (ua->created_at < ub->created_at);
  }
  return sorted(r, a, b);
}

static int mem_list_users_q(ForgoAuthStore *st,
                            const ForgoAuthStoreListQuery *q,
                            ForgoAuthStoreUser *out, int max,
                            ForgoAuthStoreListResult *result) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreUser *matches[STORE_CAP];
  int n = 0;

  /* Filter pass */
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUser *e = &ms->users[i];
    if (!e->occupied)
      continue;
    if (q->search && q->search[0]) {
      if (!ci_contains(e->username, q->search) &&
          !ci_contains(e->display_name, q->search))
        continue;
    }
    if (q->status_csv && q->status_csv[0]) {
      if (!int_in_csv(e->status, q->status_csv))
        continue;
    } else if (q->status_filter >= 0 && e->status != q->status_filter) {
      continue;
    }
    matches[n++] = e;
  }

  /* Sort pass */
  s_sort_col = q->sort_col;
  s_sort_dir = q->sort_dir;
  if (n > 1)
    qsort(matches, (size_t)n, sizeof(matches[0]), cmp_user_ptr);

  /* Paginate */
  int offset = q->offset < 0 ? 0 : q->offset < n ? q->offset : n;
  int limit = q->limit > 0 ? q->limit : max;
  int count = 0;
  for (int i = offset; i < n && count < limit && count < max; i++)
    out[count++] = *matches[i];

  if (result) {
    result->total = n;
    result->count = count;
  }
  return count;
}

/* ---- Client list comparator ---- */

static int cmp_client_ptr(const void *a, const void *b) {
  const ForgoAuthStoreClient *ca = *(const ForgoAuthStoreClient *const *)a;
  const ForgoAuthStoreClient *cb = *(const ForgoAuthStoreClient *const *)b;
  int r = s_sort_col && strcmp(s_sort_col, "confidential") == 0
              ? ca->confidential - cb->confidential
              : 0;
  if (r == 0)
    r = strcmp(ca->client_id, cb->client_id);
  return sorted(r, a, b);
}

static int mem_list_clients_q(ForgoAuthStore *st,
                              const ForgoAuthStoreListQuery *q,
                              ForgoAuthStoreClient *out, int max,
                              ForgoAuthStoreListResult *result) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreClient *matches[STORE_CAP];
  int n = 0;

  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreClient *e = &ms->clients[i];
    if (!e->occupied)
      continue;
    if (q->search && q->search[0]) {
      if (!ci_contains(e->client_id, q->search) &&
          !ci_contains(e->description, q->search))
        continue;
    }
    matches[n++] = e;
  }

  s_sort_col = q->sort_col;
  s_sort_dir = q->sort_dir;
  if (n > 1)
    qsort(matches, (size_t)n, sizeof(matches[0]), cmp_client_ptr);

  int offset = q->offset < 0 ? 0 : q->offset < n ? q->offset : n;
  int limit = q->limit > 0 ? q->limit : max;
  int count = 0;
  for (int i = offset; i < n && count < limit && count < max; i++)
    out[count++] = *matches[i];

  if (result) {
    result->total = n;
    result->count = count;
  }
  return count;
}

/* ---- Domain list comparator ---- */

static int cmp_domain_ptr(const void *a, const void *b) {
  const ForgoAuthStoreDomain *da = *(const ForgoAuthStoreDomain *const *)a;
  const ForgoAuthStoreDomain *db = *(const ForgoAuthStoreDomain *const *)b;
  int r = 0;
  if (!s_sort_col || strcmp(s_sort_col, "created_at") == 0) {
    r = (da->created_at > db->created_at) - (da->created_at < db->created_at);
  } else if (strcmp(s_sort_col, "display_name") == 0) {
    r = strcmp(da->display_name, db->display_name);
  } else if (strcmp(s_sort_col, "domain_id") == 0) {
    r = strcmp(da->domain_id, db->domain_id);
  } else {
    r = (da->created_at > db->created_at) - (da->created_at < db->created_at);
  }
  return sorted(r, a, b);
}

static int mem_list_domains_q(ForgoAuthStore *st,
                              const ForgoAuthStoreListQuery *q,
                              ForgoAuthStoreDomain *out, int max,
                              ForgoAuthStoreListResult *result) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreDomain *matches[MAX_DOMAINS];
  int n = 0;

  for (int i = 0; i < MAX_DOMAINS; i++) {
    ForgoAuthStoreDomain *e = &ms->domains[i];
    if (!e->occupied)
      continue;
    if (q->search && q->search[0]) {
      if (!ci_contains(e->display_name, q->search) &&
          !ci_contains(e->domain_id, q->search))
        continue;
    }
    matches[n++] = e;
  }

  s_sort_col = q->sort_col;
  s_sort_dir = q->sort_dir;
  if (n > 1)
    qsort(matches, (size_t)n, sizeof(matches[0]), cmp_domain_ptr);

  int offset = q->offset < 0 ? 0 : q->offset < n ? q->offset : n;
  int limit = q->limit > 0 ? q->limit : max;
  int count = 0;
  for (int i = offset; i < n && count < limit && count < max; i++)
    out[count++] = *matches[i];

  if (result) {
    result->total = n;
    result->count = count;
  }
  return count;
}

/* ---- Invite list comparator ---- */

static int cmp_invite_ptr(const void *a, const void *b) {
  const ForgoAuthStoreInvite *ia = *(const ForgoAuthStoreInvite *const *)a;
  const ForgoAuthStoreInvite *ib = *(const ForgoAuthStoreInvite *const *)b;
  int r = 0;
  if (!s_sort_col || strcmp(s_sort_col, "expires_at") == 0) {
    r = (ia->expires_at > ib->expires_at) - (ia->expires_at < ib->expires_at);
  } else if (strcmp(s_sort_col, "code") == 0) {
    r = strcmp(ia->code, ib->code);
  } else if (strcmp(s_sort_col, "reserved_username") == 0) {
    r = strcmp(ia->reserved_username, ib->reserved_username);
  } else {
    r = (ia->expires_at > ib->expires_at) - (ia->expires_at < ib->expires_at);
  }
  return sorted(r, a, b);
}

static int mem_list_invites_q(ForgoAuthStore *st,
                              const ForgoAuthStoreListQuery *q,
                              ForgoAuthStoreInvite *out, int max,
                              ForgoAuthStoreListResult *result) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreInvite *matches[STORE_CAP];
  int n = 0;

  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreInvite *e = &ms->invites[i];
    if (!e->occupied)
      continue;
    if (q->search && q->search[0]) {
      if (!ci_contains(e->reserved_username, q->search) &&
          !ci_contains(e->code, q->search))
        continue;
    }
    matches[n++] = e;
  }

  s_sort_col = q->sort_col;
  s_sort_dir = q->sort_dir;
  if (n > 1)
    qsort(matches, (size_t)n, sizeof(matches[0]), cmp_invite_ptr);

  int offset = q->offset < 0 ? 0 : q->offset < n ? q->offset : n;
  int limit = q->limit > 0 ? q->limit : max;
  int count = 0;
  for (int i = offset; i < n && count < limit && count < max; i++)
    out[count++] = *matches[i];

  if (result) {
    result->total = n;
    result->count = count;
  }
  return count;
}

/* ---- Reserved username list comparator ---- */

static int cmp_reserved_username_ptr(const void *a, const void *b) {
  const ForgoAuthStoreReservedUsername *ra =
      *(const ForgoAuthStoreReservedUsername *const *)a;
  const ForgoAuthStoreReservedUsername *rb =
      *(const ForgoAuthStoreReservedUsername *const *)b;
  int r = 0;
  if (!s_sort_col || strcmp(s_sort_col, "username") == 0) {
    r = strcmp(ra->username, rb->username);
  } else if (strcmp(s_sort_col, "created_at") == 0) {
    r = (ra->created_at > rb->created_at) - (ra->created_at < rb->created_at);
  } else {
    r = strcmp(ra->username, rb->username);
  }
  return sorted(r, a, b);
}

static int mem_list_reserved_usernames_q(ForgoAuthStore *st,
                                         const ForgoAuthStoreListQuery *q,
                                         ForgoAuthStoreReservedUsername *out,
                                         int max,
                                         ForgoAuthStoreListResult *result) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreReservedUsername *matches[STORE_CAP];
  int n = 0;

  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreReservedUsername *e = &ms->reserved_usernames[i];
    if (!e->occupied)
      continue;
    if (q->search && q->search[0]) {
      if (!ci_contains(e->username, q->search))
        continue;
    }
    matches[n++] = e;
  }

  s_sort_col = q->sort_col;
  s_sort_dir = q->sort_dir;
  if (n > 1)
    qsort(matches, (size_t)n, sizeof(matches[0]), cmp_reserved_username_ptr);

  int offset = q->offset < 0 ? 0 : q->offset < n ? q->offset : n;
  int limit = q->limit > 0 ? q->limit : max;
  int count = 0;
  for (int i = offset; i < n && count < limit && count < max; i++)
    out[count++] = *matches[i];

  if (result) {
    result->total = n;
    result->count = count;
  }
  return count;
}

/* ---- User session list comparator ---- */

static int cmp_user_session_ptr(const void *a, const void *b) {
  const ForgoAuthStoreUserSession *sa =
      *(const ForgoAuthStoreUserSession *const *)a;
  const ForgoAuthStoreUserSession *sb =
      *(const ForgoAuthStoreUserSession *const *)b;
  int r = 0;
  if (!s_sort_col || strcmp(s_sort_col, "created_at") == 0) {
    r = (sa->created_at > sb->created_at) - (sa->created_at < sb->created_at);
  } else if (strcmp(s_sort_col, "user_id") == 0) {
    r = strcmp(sa->user_id, sb->user_id);
  } else if (strcmp(s_sort_col, "auth_method") == 0) {
    r = strcmp(sa->auth_method, sb->auth_method);
  } else if (strcmp(s_sort_col, "expires_at") == 0) {
    r = (sa->expires_at > sb->expires_at) - (sa->expires_at < sb->expires_at);
  } else {
    r = (sa->created_at > sb->created_at) - (sa->created_at < sb->created_at);
  }
  return sorted(r, a, b);
}

static int mem_list_user_sessions_q(ForgoAuthStore *st,
                                    const ForgoAuthStoreListQuery *q,
                                    ForgoAuthStoreUserSession *out, int max,
                                    ForgoAuthStoreListResult *result) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreUserSession *matches[STORE_CAP];
  int n = 0;
  time_t now = time(NULL);

  /* Filter pass */
  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreUserSession *e = &ms->user_sessions[i];
    if (!e->occupied || e->expires_at <= now)
      continue;
    if (q->search && q->search[0]) {
      if (!ci_contains(e->user_id, q->search) &&
          !ci_contains(e->auth_method, q->search))
        continue;
    }
    if (q->method && q->method[0]) {
      if (!str_in_csv(e->auth_method, q->method))
        continue;
    }
    matches[n++] = e;
  }

  /* Sort pass */
  s_sort_col = q->sort_col;
  s_sort_dir = q->sort_dir;
  if (n > 1)
    qsort(matches, (size_t)n, sizeof(matches[0]), cmp_user_session_ptr);

  /* Paginate */
  int offset = q->offset < 0 ? 0 : q->offset < n ? q->offset : n;
  int limit = q->limit > 0 ? q->limit : max;
  int count = 0;
  for (int i = offset; i < n && count < limit && count < max; i++)
    out[count++] = *matches[i];

  if (result) {
    result->total = n;
    result->count = count;
  }
  return count;
}

/* ---- Blocked username list comparator ---- */

static int cmp_blocked_username_ptr(const void *a, const void *b) {
  const ForgoAuthStoreBlockedUsername *ba =
      *(const ForgoAuthStoreBlockedUsername *const *)a;
  const ForgoAuthStoreBlockedUsername *bb =
      *(const ForgoAuthStoreBlockedUsername *const *)b;
  int r = 0;
  if (!s_sort_col || strcmp(s_sort_col, "username") == 0) {
    r = strcmp(ba->username, bb->username);
  } else if (strcmp(s_sort_col, "created_at") == 0) {
    r = (ba->created_at > bb->created_at) - (ba->created_at < bb->created_at);
  } else {
    r = strcmp(ba->username, bb->username);
  }
  return sorted(r, a, b);
}

static int mem_list_blocked_usernames_q(ForgoAuthStore *st,
                                        const ForgoAuthStoreListQuery *q,
                                        ForgoAuthStoreBlockedUsername *out,
                                        int max,
                                        ForgoAuthStoreListResult *result) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreBlockedUsername *matches[STORE_CAP];
  int n = 0;

  for (int i = 0; i < STORE_CAP; i++) {
    ForgoAuthStoreBlockedUsername *e = &ms->blocked_usernames[i];
    if (!e->occupied)
      continue;
    if (q->search && q->search[0]) {
      if (!ci_contains(e->username, q->search))
        continue;
    }
    matches[n++] = e;
  }

  s_sort_col = q->sort_col;
  s_sort_dir = q->sort_dir;
  if (n > 1)
    qsort(matches, (size_t)n, sizeof(matches[0]), cmp_blocked_username_ptr);

  int offset = q->offset < 0 ? 0 : q->offset < n ? q->offset : n;
  int limit = q->limit > 0 ? q->limit : max;
  int count = 0;
  for (int i = offset; i < n && count < limit && count < max; i++)
    out[count++] = *matches[i];

  if (result) {
    result->total = n;
    result->count = count;
  }
  return count;
}

/* ---- Audit event list (paginated) ---- */

static int cmp_audit_ptr(const void *a, const void *b) {
  const ForgoAuthStoreAuditEvent *ea =
      *(const ForgoAuthStoreAuditEvent *const *)a;
  const ForgoAuthStoreAuditEvent *eb =
      *(const ForgoAuthStoreAuditEvent *const *)b;
  int r = 0;
  if (!s_sort_col || strcmp(s_sort_col, "timestamp") == 0) {
    r = (ea->timestamp > eb->timestamp) - (ea->timestamp < eb->timestamp);
  } else if (strcmp(s_sort_col, "event") == 0) {
    r = strcmp(ea->event, eb->event);
  } else if (strcmp(s_sort_col, "severity") == 0) {
    r = ea->severity - eb->severity;
  } else if (strcmp(s_sort_col, "actor_id") == 0) {
    r = strcmp(ea->actor_id, eb->actor_id);
  } else {
    r = (ea->timestamp > eb->timestamp) - (ea->timestamp < eb->timestamp);
  }
  /* Of the same moment: the ring's next place has the oldest */
  if (r == 0)
    r = (ea->seq - s_audit_head + STORE_CAP) % STORE_CAP -
        (eb->seq - s_audit_head + STORE_CAP) % STORE_CAP;
  return s_sort_dir == FORGO_AUTH_STORE_SORT_DESC ? -r : r;
}

static int mem_list_audit_events_q(ForgoAuthStore *st,
                                   const ForgoAuthStoreListQuery *q,
                                   const ForgoAuthStoreAuditFilter *f,
                                   ForgoAuthStoreAuditEvent *out, int max,
                                   ForgoAuthStoreListResult *result) {
  MemStore *ms = (MemStore *)st;
  ForgoAuthStoreAuditEvent *matches[STORE_CAP];
  int n = 0;

  for (int i = 0; i < ms->audit_count; i++) {
    int idx = (ms->audit_head - 1 - i + STORE_CAP) % STORE_CAP;
    ForgoAuthStoreAuditEvent *e = &ms->audit_events[idx];
    if (!e->occupied)
      continue;
    /* Apply audit-specific filters */
    if (f) {
      if (f->event_prefix && f->event_prefix[0] &&
          !matches_event_prefix(e->event, f->event_prefix))
        continue;
      if (f->since > 0 && e->timestamp < f->since)
        continue;
      if (f->severity >= 0 && e->severity != f->severity)
        continue;
    }
    /* Apply search from ListQuery */
    if (q->search && q->search[0]) {
      if (!ci_contains(e->event, q->search) &&
          !ci_contains(e->actor_id, q->search) &&
          !ci_contains(e->detail, q->search))
        continue;
    }
    matches[n++] = e;
  }

  /* Sort */
  s_audit_head = ms->audit_head;
  s_sort_col = q->sort_col;
  s_sort_dir = q->sort_dir;
  if (n > 1)
    qsort(matches, (size_t)n, sizeof(matches[0]), cmp_audit_ptr);

  /* Paginate */
  int offset = q->offset < 0 ? 0 : q->offset < n ? q->offset : n;
  int limit = q->limit > 0 ? q->limit : max;
  int count = 0;
  for (int i = offset; i < n && count < limit && count < max; i++) {
    out[count] = *matches[i];
    out[count].seq = (int)((char *)matches[i] - (char *)ms->audit_events) /
                     (int)sizeof(ForgoAuthStoreAuditEvent);
    count++;
  }

  if (result) {
    result->total = n;
    result->count = count;
  }
  return count;
}

/* ---- Lifecycle ---- */

static int mem_audit_event_seq(ForgoAuthStore *st) {
  MemStore *ms = (MemStore *)st;
  return ms->audit_head;
}

static int mem_purge(ForgoAuthStore *st, time_t now) {
  MemStore *ms = (MemStore *)st;
  int n = 0;
#define PURGE(table, used, after)                                              \
  for (int i = 0; i < STORE_CAP; i++)                                          \
    if (ms->table[i].used && ms->table[i].expires_at < now - (after)) {        \
      memset(&ms->table[i], 0, sizeof(ms->table[i]));                          \
      n++;                                                                     \
    }
  PURGE(auth_codes, occupied, 86400)
  PURGE(device_codes, occupied, 3600)
  PURGE(email_codes, nonce[0], 86400)
  PURGE(revoked_tokens, occupied, 60)
  PURGE(sessions, occupied, 60)
  PURGE(user_sessions, occupied, 60)
#undef PURGE
  for (int i = 0; i < STORE_CAP; i++)
    if (ms->login_failures[i].last_at &&
        ms->login_failures[i].last_at < now - 2592000) {
      memset(&ms->login_failures[i], 0, sizeof(ms->login_failures[i]));
      n++;
    }
  return n;
}

/* A forked process has a copy of everything. */
static void mem_disconnect(ForgoAuthStore *st) {
  (void)st;
}

static int mem_connect(ForgoAuthStore *st) {
  (void)st;
  return 0;
}

static void mem_destroy(ForgoAuthStore *st) {
  free(st);
}

/* ---- Vtable ---- */

static const ForgoAuthStoreOps mem_ops = {
    .find_client = mem_find_client,
    .put_client = mem_put_client,
    .remove_client = mem_remove_client,
    .list_clients = mem_list_clients,
    .find_auth_code = mem_find_auth_code,
    .add_auth_code = mem_add_auth_code,
    .consume_auth_code = mem_consume_auth_code,
    .find_device_code = mem_find_device_code,
    .find_device_by_user_code = mem_find_device_by_user_code,
    .add_device_code = mem_add_device_code,
    .set_device_poll = mem_set_device_poll,
    .approve_device_code = mem_approve_device_code,
    .deny_device_code = mem_deny_device_code,
    .consume_device_code = mem_consume_device_code,
    .find_session = mem_find_session,
    .add_session = mem_add_session,
    .consume_session = mem_consume_session,
    .revoke_session_family = mem_revoke_session_family,
    .revoke_sessions_for_user = mem_revoke_sessions_for_user,
    .is_family_active = mem_is_family_active,
    .revoke_session = mem_revoke_session,
    .add_revoked_token = mem_add_revoked_token,
    .is_token_revoked = mem_is_token_revoked,
    .find_user = mem_find_user,
    .find_user_by_username = mem_find_user_by_username,
    .find_user_by_email_hash = mem_find_user_by_email_hash,
    .add_user = mem_add_user,
    .set_user_display_name = mem_set_user_display_name,
    .set_user_username = mem_set_user_username,
    .set_user_status = mem_set_user_status,
    .set_user_email = mem_set_user_email,
    .set_email_verified = mem_set_email_verified,
    .set_user_totp = mem_set_user_totp,
    .next_user_id = mem_next_user_id,
    .reseal_user = mem_reseal_user,
    .get_setting = mem_get_setting,
    .set_setting = mem_set_setting,
    .next_setting = mem_next_setting,
    .count_login_failure = mem_count_login_failure,
    .is_login_locked = mem_is_login_locked,
    .clear_login_failures = mem_clear_login_failures,
    .use_totp_step = mem_use_totp_step,
    .use_recovery_code = mem_use_recovery_code,
    .list_users = mem_list_users,
    .remove_user = mem_remove_user,
    .find_user_session = mem_find_user_session,
    .add_user_session = mem_add_user_session,
    .set_session_totp = mem_set_session_totp,
    .revoke_user_session = mem_revoke_user_session,
    .revoke_user_sessions_for_user = mem_revoke_user_sessions_for_user,
    .list_user_sessions = mem_list_user_sessions,
    .find_invite = mem_find_invite,
    .add_invite = mem_add_invite,
    .redeem_invite = mem_redeem_invite,
    .add_email_code = mem_add_email_code,
    .find_email_code = mem_find_email_code,
    .take_email_send = mem_take_email_send,
    .use_email_code = mem_use_email_code,
    .list_invites = mem_list_invites,
    .remove_invite = mem_remove_invite,
    .find_reserved_username = mem_find_reserved_username,
    .add_reserved_username = mem_add_reserved_username,
    .remove_reserved_username = mem_remove_reserved_username,
    .list_reserved_usernames = mem_list_reserved_usernames,
    .find_blocked_username = mem_find_blocked_username,
    .add_blocked_username = mem_add_blocked_username,
    .remove_blocked_username = mem_remove_blocked_username,
    .list_blocked_usernames = mem_list_blocked_usernames,
    .add_audit_event = mem_add_audit_event,
    .list_audit_events = mem_list_audit_events,
    .count_audit_events = mem_count_audit_events,
    .audit_event_seq = mem_audit_event_seq,
    .find_domain = mem_find_domain,
    .put_domain = mem_put_domain,
    .list_domains = mem_list_domains,
    .remove_domain = mem_remove_domain,
    .add_user_role = mem_add_user_role,
    .remove_user_role = mem_remove_user_role,
    .list_user_roles = mem_list_user_roles,
    .list_users_q = mem_list_users_q,
    .list_clients_q = mem_list_clients_q,
    .list_domains_q = mem_list_domains_q,
    .list_invites_q = mem_list_invites_q,
    .list_reserved_usernames_q = mem_list_reserved_usernames_q,
    .list_blocked_usernames_q = mem_list_blocked_usernames_q,
    .list_user_sessions_q = mem_list_user_sessions_q,
    .list_audit_events_q = mem_list_audit_events_q,
    .purge = mem_purge,
    .disconnect = mem_disconnect,
    .connect = mem_connect,
    .destroy = mem_destroy,
};

ForgoAuthStore *forgo_auth_store_memory_create(void) {
  MemStore *ms = calloc(1, sizeof(MemStore));
  if (!ms)
    return NULL;
  ms->base.ops = &mem_ops;
  return &ms->base;
}
