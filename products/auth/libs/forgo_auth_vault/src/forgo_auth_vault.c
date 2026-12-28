/*
    forgo_auth_vault.c
    ------------------
    See forgo_auth_vault.h.
*/

#include "forgo_auth_vault.h"

#include "forgo_auth_util.h"
#include "forgo_crypto.h"

#include <stdio.h>
#include <string.h>

/* The name of the store's setting that says whose key it is */
#define KEY_SETTING "encryption_key"

/* The hashes of recovery codes, after the key they were made with */
#define CODES_LEN (32 + FORGO_AUTH_VAULT_CODES * 32)

static void subkey(const uint8_t key[32], const char *label, uint8_t out[32]) {
  forgo_crypto_hmac_sha256(key, 32, (const uint8_t *)label, strlen(label), out);
}

static void to_hex(const uint8_t *b, size_t len, char *out) {
  for (size_t i = 0; i < len; i++)
    snprintf(out + i * 2, 3, "%02x", b[i]);
}

void forgo_auth_vault_init(ForgoAuthVault *v, const uint8_t key[32]) {
  memset(v, 0, sizeof(*v));
  subkey(key, "forgo:2:email", v->email);
  subkey(key, "forgo:2:totp", v->totp);
  subkey(key, "forgo:2:recovery", v->recovery);
  subkey(key, "forgo:2:pending-totp", v->pending_totp);
  subkey(key, "forgo:2:email-index", v->email_index);
  subkey(key, "forgo:2:login-code", v->login_code);
  subkey(key, "forgo:2:change-code", v->change_code);
  subkey(key, "forgo:2:verify-link", v->verify_link);
  subkey(key, "forgo:2:admin-session", v->admin_session);
  subkey(key, "forgo:2:known-browser", v->known_browser);
  uint8_t id[32];
  subkey(key, "forgo:2:id", id);
  to_hex(id, 16, v->id);
}

static void init_legacy(ForgoAuthVault *v, const uint8_t key[32]) {
  memset(v, 0, sizeof(*v));
  subkey(key, "forgo:email-encrypt", v->email);
  subkey(key, "forgo:totp-encrypt", v->totp);
  subkey(key, "forgo:recovery-encrypt", v->recovery);
  v->legacy = 1;
}

/* ========================================================================= */
/*  Records                                                                  */
/* ========================================================================= */

/* One encrypted field of a user */
typedef struct {
  const char *name;
  uint8_t *data;
  size_t *len;
  uint8_t *nonce;
  uint8_t *tag;
} Field;

static Field email_field(ForgoAuthStoreUser *u) {
  return (Field){"email", u->email_enc, &u->email_enc_len, u->email_nonce,
                 u->email_tag};
}

static Field totp_field(ForgoAuthStoreUser *u) {
  return (Field){"totp", u->totp_secret_enc, &u->totp_secret_enc_len,
                 u->totp_nonce, u->totp_tag};
}

static Field recovery_field(ForgoAuthStoreUser *u) {
  return (Field){"recovery", u->recovery_codes_enc, &u->recovery_codes_enc_len,
                 u->recovery_nonce, u->recovery_tag};
}

static int seal(const uint8_t key[32], const char *user_id, Field f,
                const uint8_t *plain, size_t len) {
  char owner[FORGO_AUTH_STORE_MAX_ID + 16];
  int n = snprintf(owner, sizeof(owner), "%s:%s", f.name, user_id);
  if (len > FORGO_AUTH_STORE_MAX_ENCRYPTED || !user_id[0])
    return -1;
  forgo_crypto_random_bytes(f.nonce, 12);
  *f.len = len;
  return forgo_crypto_chacha20poly1305_seal(key, f.nonce, plain, len,
                                            (const uint8_t *)owner, (size_t)n,
                                            f.data, f.tag);
}

/* plain has room for cap bytes. Returns their number, or 0. */
static size_t open_field(const ForgoAuthVault *v, const uint8_t key[32],
                         const char *user_id, Field f, uint8_t *plain,
                         size_t cap) {
  char owner[FORGO_AUTH_STORE_MAX_ID + 16];
  int n = snprintf(owner, sizeof(owner), "%s:%s", f.name, user_id);
  if (*f.len == 0 || *f.len > cap)
    return 0;
  int rc =
      v->legacy
          ? forgo_crypto_legacy_open(key, f.nonce, f.data, *f.len, f.tag, plain)
          : forgo_crypto_chacha20poly1305_open(key, f.nonce, f.data, *f.len,
                                               (const uint8_t *)owner,
                                               (size_t)n, f.tag, plain);
  return rc == 0 ? *f.len : 0;
}

/* The fields of a user that is only read. Nothing is written through them. */
static ForgoAuthStoreUser *readable(const ForgoAuthStoreUser *u) {
  union {
    const ForgoAuthStoreUser *in;
    ForgoAuthStoreUser *out;
  } p = {u};
  return p.out;
}

/* -- Email ------------------------------------------------------------------ */

static void hash_address(const ForgoAuthVault *v, const char *normal,
                         uint8_t out[32]) {
  forgo_crypto_hmac_sha256(v->email_index, 32, (const uint8_t *)normal,
                           strlen(normal), out);
}

int forgo_auth_vault_email_hash(const ForgoAuthVault *v, const char *email,
                                uint8_t out[32]) {
  char normal[256];
  if (forgo_auth_util_normalize_email(email, normal, sizeof(normal)) != 0)
    return -1;
  hash_address(v, normal, out);
  return 0;
}

int forgo_auth_vault_set_email(const ForgoAuthVault *v, ForgoAuthStoreUser *u,
                               const char *email) {
  uint8_t hash[32];
  if (forgo_auth_vault_email_hash(v, email, hash) != 0 ||
      seal(v->email, u->user_id, email_field(u), (const uint8_t *)email,
           strlen(email)) != 0)
    return -1;
  memcpy(u->email_hash, hash, 32);
  u->has_email = 1;
  return 0;
}

int forgo_auth_vault_get_email(const ForgoAuthVault *v,
                               const ForgoAuthStoreUser *u, char out[256]) {
  size_t n = open_field(v, v->email, u->user_id, email_field(readable(u)),
                        (uint8_t *)out, 255);
  out[n] = '\0';
  return n > 0 ? 0 : -1;
}

/* -- TOTP ------------------------------------------------------------------- */

int forgo_auth_vault_set_totp(const ForgoAuthVault *v, ForgoAuthStoreUser *u,
                              const uint8_t *secret, size_t len) {
  if (len == 0 || len > FORGO_AUTH_VAULT_TOTP_MAX)
    return -1;
  return seal(v->totp, u->user_id, totp_field(u), secret, len);
}

int forgo_auth_vault_get_totp(const ForgoAuthVault *v,
                              const ForgoAuthStoreUser *u,
                              uint8_t secret[FORGO_AUTH_VAULT_TOTP_MAX],
                              size_t *len) {
  *len = open_field(v, v->totp, u->user_id, totp_field(readable(u)), secret,
                    FORGO_AUTH_VAULT_TOTP_MAX);
  return *len > 0 ? 0 : -1;
}

int forgo_auth_vault_seal_pending(const ForgoAuthVault *v,
                                  const char *session_id,
                                  const uint8_t secret[20],
                                  char hex[FORGO_AUTH_VAULT_PENDING_HEX]) {
  uint8_t b[12 + 16 + 20];
  forgo_crypto_random_bytes(b, 12);
  if (forgo_crypto_chacha20poly1305_seal(
          v->pending_totp, b, secret, 20, (const uint8_t *)session_id,
          strlen(session_id), b + 28, b + 12) != 0)
    return -1;
  to_hex(b, sizeof(b), hex);
  return 0;
}

int forgo_auth_vault_open_pending(const ForgoAuthVault *v,
                                  const char *session_id, const char *hex,
                                  uint8_t secret[20]) {
  uint8_t b[12 + 16 + 20];
  if (strlen(hex) != sizeof(b) * 2)
    return -1;
  for (size_t i = 0; i < sizeof(b); i++) {
    unsigned byte;
    if (sscanf(hex + i * 2, "%2x", &byte) != 1)
      return -1;
    b[i] = (uint8_t)byte;
  }
  return forgo_crypto_chacha20poly1305_open(v->pending_totp, b, b + 28, 20,
                                            (const uint8_t *)session_id,
                                            strlen(session_id), b + 12, secret);
}

/* -- Recovery codes --------------------------------------------------------- */

int forgo_auth_vault_new_codes(
    const ForgoAuthVault *v, ForgoAuthStoreUser *u,
    char codes[FORGO_AUTH_VAULT_CODES][FORGO_AUTH_VAULT_CODE_LEN + 1]) {
  /* 32 of them, none easily taken for another */
  static const char alphabet[] = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
  uint8_t plain[CODES_LEN];
  forgo_crypto_random_bytes(plain, 32);
  for (int i = 0; i < FORGO_AUTH_VAULT_CODES; i++) {
    uint8_t r[FORGO_AUTH_VAULT_CODE_LEN];
    forgo_crypto_random_bytes(r, sizeof(r));
    for (int j = 0; j < FORGO_AUTH_VAULT_CODE_LEN; j++)
      codes[i][j] = alphabet[r[j] % 32];
    codes[i][FORGO_AUTH_VAULT_CODE_LEN] = '\0';
    forgo_crypto_hmac_sha256(plain, 32, (const uint8_t *)codes[i],
                             FORGO_AUTH_VAULT_CODE_LEN, plain + 32 + i * 32);
  }
  int rc =
      seal(v->recovery, u->user_id, recovery_field(u), plain, sizeof(plain));
  u->recovery_used_mask = 0;
  forgo_crypto_wipe(plain, sizeof(plain));
  return rc;
}

int forgo_auth_vault_find_code(const ForgoAuthVault *v,
                               const ForgoAuthStoreUser *u, const char *code) {
  uint8_t plain[CODES_LEN], hash[32];
  int found = -1;
  if (strlen(code) != FORGO_AUTH_VAULT_CODE_LEN ||
      open_field(v, v->recovery, u->user_id, recovery_field(readable(u)), plain,
                 sizeof(plain)) != sizeof(plain))
    return -1;
  forgo_crypto_hmac_sha256(plain, 32, (const uint8_t *)code,
                           FORGO_AUTH_VAULT_CODE_LEN, hash);
  for (int i = 0; i < FORGO_AUTH_VAULT_CODES; i++)
    if (!(u->recovery_used_mask & (1 << i)) &&
        forgo_crypto_constant_time_cmp(hash, plain + 32 + i * 32, 32) == 0)
      found = i;
  forgo_crypto_wipe(plain, sizeof(plain));
  return found;
}

/* ========================================================================= */
/*  Encrypting anew                                                          */
/* ========================================================================= */

typedef struct {
  int read;    /* records that open, with the new key or an old one */
  int lost;    /* that open with none */
  int changed; /* users encrypted anew */
} Count;

/* Encrypt a user's records anew that only an old key opens. */
static int convert_user(const ForgoAuthVault *v, const ForgoAuthVault *from,
                        int num_from, int only_look, ForgoAuthStoreUser *u,
                        Count *n) {
  uint8_t plain[FORGO_AUTH_STORE_MAX_ENCRYPTED + 1];
  int changed = 0;

  for (int k = 0; k < 3; k++) {
    Field f = k == 0   ? email_field(u)
              : k == 1 ? totp_field(u)
                       : recovery_field(u);
    const uint8_t *key = k == 0 ? v->email : k == 1 ? v->totp : v->recovery;
    if (*f.len == 0)
      continue;
    if (open_field(v, key, u->user_id, f, plain, sizeof(plain) - 1)) {
      n->read++;
      continue;
    }
    size_t len = 0;
    const ForgoAuthVault *old = NULL;
    for (int i = 0; i < num_from && len == 0; i++) {
      old = &from[i];
      len = open_field(old,
                       k == 0   ? old->email
                       : k == 1 ? old->totp
                                : old->recovery,
                       u->user_id, f, plain, sizeof(plain) - 1);
    }
    if (len == 0) {
      n->lost++;
      if (!only_look)
        fprintf(stderr,
                "forgo: warning: the %s of user %s opens with no key given\n",
                f.name, u->user_id);
      continue;
    }
    n->read++;
    changed = 1;
    if (k == 2 && old->legacy && len == CODES_LEN - 32) {
      /* The hashes were made with the encryption key */
      memmove(plain + 32, plain, len);
      memcpy(plain, old->recovery, 32);
      len += 32;
    }
    if (seal(key, u->user_id, f, plain, len) != 0)
      return -1;
    if (k == 0) {
      plain[len] = '\0';
      if (forgo_auth_vault_email_hash(v, (char *)plain, u->email_hash) != 0)
        /* Not an address by today's rules. It keeps an entry of its own */
        hash_address(v, (char *)plain, u->email_hash);
    }
  }
  forgo_crypto_wipe(plain, sizeof(plain));
  return changed;
}

/* Encrypt all users anew, or only count what opens. */
static int convert(const ForgoAuthVault *v, const ForgoAuthVault *from,
                   int num_from, ForgoAuthStore *st, int only_look, Count *n) {
  char last[FORGO_AUTH_STORE_MAX_ID] = "", id[FORGO_AUTH_STORE_MAX_ID];
  int more;
  while ((more = st->ops->next_user_id(st, last, id, sizeof(id))) == 1) {
    for (int tries = 0;; tries++) {
      const ForgoAuthStoreUser *now = st->ops->find_user(st, id);
      if (!now) {
        /* Deleted meanwhile, or the store failed? */
        char again[FORGO_AUTH_STORE_MAX_ID];
        if (st->ops->next_user_id(st, last, again, sizeof(again)) < 0 ||
            strcmp(again, id) == 0)
          return -1;
        break;
      }
      const ForgoAuthStoreUser before = *now;
      ForgoAuthStoreUser after = before;
      Count one = {0};
      int changed = convert_user(v, from, num_from, only_look, &after, &one);
      if (changed < 0)
        return -1;
      if (!changed || only_look ||
          st->ops->reseal_user(st, &before, &after) == 0) {
        n->read += one.read;
        n->lost += one.lost;
        n->changed += changed;
        break;
      }
      /* Another server was first: look again */
      if (tries == 3)
        return -1;
    }
    snprintf(last, sizeof(last), "%s", id);
  }
  return more;
}

int forgo_auth_vault_open_store(ForgoAuthVault *v, ForgoAuthStore *st,
                                const uint8_t key[32], const uint8_t *old_key,
                                int accept_lost, char *why, size_t cap) {
  forgo_auth_vault_init(v, key);

  char set[80] = "";
  if (st->ops->get_setting(st, KEY_SETTING, set, sizeof(set)) < 0) {
    snprintf(why, cap, "the store can't be read");
    return -1;
  }
  if (strcmp(set, v->id) == 0)
    return 0;

  /* The setting is "ID", or while records are encrypted anew "FROM>TO". FROM
     is "" for the version before settings, whose key could be either */
  ForgoAuthVault from[3];
  int num_from = 0;
  char change[80];
  if (old_key)
    forgo_auth_vault_init(&from[num_from++], old_key);
  char *to = strchr(set, '>');
  size_t from_len = to ? (size_t)(to - set) : strlen(set);
  if (to && strcmp(to + 1, v->id) != 0) {
    snprintf(why, cap,
             "a change of the encryption key was interrupted. Finish it first, "
             "with the new key of that time in FORGO_AUTH_ENCRYPTION_KEY and "
             "the one before in FORGO_AUTH_ENCRYPTION_KEY_OLD");
    return -1;
  }
  if (from_len == 0) {
    init_legacy(&from[num_from++], key);
    if (old_key)
      init_legacy(&from[num_from++], old_key);
  } else if (!old_key || strlen(from[0].id) != from_len ||
             memcmp(set, from[0].id, from_len) != 0) {
    snprintf(why, cap,
             "the store is encrypted with another key than "
             "FORGO_AUTH_ENCRYPTION_KEY%s",
             old_key ? " or FORGO_AUTH_ENCRYPTION_KEY_OLD"
                     : ". To change the key, give the one until now in "
                       "FORGO_AUTH_ENCRYPTION_KEY_OLD");
    return -1;
  }

  /* A wrong key must not even begin */
  Count n = {0};
  if (!to) {
    if (convert(v, from, num_from, st, 1, &n) != 0) {
      snprintf(why, cap, "the store can't be read");
      return -1;
    }
    if (n.read == 0 && n.lost > 0) {
      snprintf(why, cap,
               "FORGO_AUTH_ENCRYPTION_KEY opens none of the store's records: "
               "it isn't the key they were encrypted with");
      return -1;
    }
  }
  snprintf(change, sizeof(change), "%.*s>%s", (int)from_len, set, v->id);
  if (!to && st->ops->set_setting(st, KEY_SETTING, change, set) != 0) {
    /* Another server may be doing, or have done, the same */
    char now[80];
    st->ops->get_setting(st, KEY_SETTING, now, sizeof(now));
    if (strcmp(now, v->id) == 0)
      return 0;
    if (strcmp(now, change) != 0) {
      snprintf(why, cap,
               "the store can't be written, or a server with another "
               "key uses it");
      return -1;
    }
  }

  n = (Count){0};
  int rc = convert(v, from, num_from, st, 0, &n);
  forgo_crypto_wipe(from, sizeof(from));
  if (rc != 0) {
    snprintf(why, cap,
             "encrypting the store's records anew failed. Nothing is lost: "
             "start again to go on with it");
    return -1;
  }
  if (n.changed > 0)
    fprintf(stderr, "forgo: encrypted the records of %d users anew\n",
            n.changed);
  if (n.lost > 0 && !accept_lost) {
    snprintf(why, cap,
             "%d records, listed above, open with no key given. Give the key "
             "they were encrypted with in FORGO_AUTH_ENCRYPTION_KEY_OLD. If it "
             "is gone, set FORGO_AUTH_ACCEPT_LOST_RECORDS=yes once: these "
             "users then have to set those things up again",
             n.lost);
    return -1;
  }

  if (st->ops->set_setting(st, KEY_SETTING, v->id, change) == 0)
    return 0;
  if (st->ops->get_setting(st, KEY_SETTING, set, sizeof(set)) == 1 &&
      strcmp(set, v->id) == 0)
    return 0;
  snprintf(why, cap,
           "the store can't be written, or a server with another key "
           "uses it");
  return -1;
}
