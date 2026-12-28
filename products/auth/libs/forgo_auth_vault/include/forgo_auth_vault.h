/*
    forgo_auth_vault.h
    ------------------
    What is kept secret in the store: users' email addresses, TOTP secrets and
    recovery codes. All of it is encrypted here, with ChaCha20-Poly1305 and
    keys made from FORGO_AUTH_ENCRYPTION_KEY.

    A record is bound to its user and its field: moved to another, it doesn't
    open. The store knows which key it belongs to, so that a server with the
    wrong one doesn't start.
*/

#ifndef FORGO_AUTH_VAULT_H
#define FORGO_AUTH_VAULT_H

#include "forgo_auth_store.h"

#include <stddef.h>
#include <stdint.h>

#define FORGO_AUTH_VAULT_CODES 10
#define FORGO_AUTH_VAULT_CODE_LEN 8
#define FORGO_AUTH_VAULT_TOTP_MAX 64

typedef struct {
  /* Encryption */
  uint8_t email[32];
  uint8_t totp[32];
  uint8_t recovery[32];
  uint8_t pending_totp[32];
  /* HMAC */
  uint8_t email_index[32];   /* finds a user by address */
  uint8_t login_code[32];    /* codes sent by email */
  uint8_t change_code[32];   /* the same, to change the address */
  uint8_t verify_link[32];   /* links to verify an address */
  uint8_t admin_session[32]; /* cookies of the admin pages */
  uint8_t known_browser[32]; /* cookies of browsers a user logged in with */
  /* Tells keys apart, and gives none of them away */
  char id[33];
  int legacy; /* only opens: as it was before version 2 */
} ForgoAuthVault;

void forgo_auth_vault_init(ForgoAuthVault *v, const uint8_t key[32]);

/* Before the server does anything else: make sure that this is the key the
   store's records are encrypted with. If they are of an older version, or
   encrypted with old_key (NULL if there is none), they are encrypted anew.
   This can be interrupted, and done by several servers at a time: until it is
   finished, the store takes no other keys. If records open with none of them,
   it isn't finished unless accept_lost. Returns 0, or -1 with the reason, for
   the operator, in why. */
int forgo_auth_vault_open_store(ForgoAuthVault *v, ForgoAuthStore *st,
                                const uint8_t key[32], const uint8_t *old_key,
                                int accept_lost, char *why, size_t cap);

/* -- Email ------------------------------------------------------------------ */

/* What to find a user by. Returns -1 if it isn't an address. */
int forgo_auth_vault_email_hash(const ForgoAuthVault *v, const char *email,
                                uint8_t out[32]);

/* Set all of a user's email fields but email_verified. user_id must be set.
   Returns -1 if it isn't an address, and changes nothing. */
int forgo_auth_vault_set_email(const ForgoAuthVault *v, ForgoAuthStoreUser *u,
                               const char *email);

/* "" and -1 if there is none, or it doesn't open. */
int forgo_auth_vault_get_email(const ForgoAuthVault *v,
                               const ForgoAuthStoreUser *u, char out[256]);

/* -- TOTP ------------------------------------------------------------------- */

int forgo_auth_vault_set_totp(const ForgoAuthVault *v, ForgoAuthStoreUser *u,
                              const uint8_t *secret, size_t len);
int forgo_auth_vault_get_totp(const ForgoAuthVault *v,
                              const ForgoAuthStoreUser *u,
                              uint8_t secret[FORGO_AUTH_VAULT_TOTP_MAX],
                              size_t *len);

/* A secret that waits to be confirmed, in hex, for one browser session. */
#define FORGO_AUTH_VAULT_PENDING_HEX ((12 + 16 + 20) * 2 + 1)
int forgo_auth_vault_seal_pending(const ForgoAuthVault *v,
                                  const char *session_id,
                                  const uint8_t secret[20],
                                  char hex[FORGO_AUTH_VAULT_PENDING_HEX]);
int forgo_auth_vault_open_pending(const ForgoAuthVault *v,
                                  const char *session_id, const char *hex,
                                  uint8_t secret[20]);

/* -- Recovery codes --------------------------------------------------------- */

/* Make a user new ones. Only hashes of them are kept. */
int forgo_auth_vault_new_codes(
    const ForgoAuthVault *v, ForgoAuthStoreUser *u,
    char codes[FORGO_AUTH_VAULT_CODES][FORGO_AUTH_VAULT_CODE_LEN + 1]);

/* The number of an unused code, or -1. The caller then takes it, with the
   store's use_recovery_code. */
int forgo_auth_vault_find_code(const ForgoAuthVault *v,
                               const ForgoAuthStoreUser *u, const char *code);

#endif /* FORGO_AUTH_VAULT_H */
