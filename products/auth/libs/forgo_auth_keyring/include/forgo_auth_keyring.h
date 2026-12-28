/*
    forgo_auth_keyring.h
    --------------------
    The signing keys in a directory, for all workers and servers that share it:
    keyring.json, and a PEM file for each key. Retired keys are remembered by
    their ID, so that none comes back.
*/

#ifndef FORGO_AUTH_KEYRING_H
#define FORGO_AUTH_KEYRING_H

#include "forgo_auth_oauth.h"

#include <time.h>

#define FORGO_AUTH_KEYRING_RETIRED 256

typedef struct {
  ForgoAuthOAuthKey keys[FORGO_AUTH_OAUTH_MAX_KEYS];
  int n;
  char retired[FORGO_AUTH_KEYRING_RETIRED][17]; /* oldest first */
  int num_retired;
} ForgoAuthKeyring;

/* To change the keyring, or to make it: read, change and write between these.
   Makes the directory. Returns what to unlock, or -1. */
int forgo_auth_keyring_lock(const char *dir);
void forgo_auth_keyring_unlock(int lock);

/* 1 if ring was read, 0 if there is no keyring yet, -1 if it can't be used:
   the reason is on stderr. */
int forgo_auth_keyring_read(const char *dir, ForgoAuthKeyring *ring);

/* Save it: all of it, or nothing. Returns 0 or -1. */
int forgo_auth_keyring_write(const char *dir, const ForgoAuthKeyring *ring);

int forgo_auth_keyring_is_retired(const ForgoAuthKeyring *ring,
                                  const char *kid);
void forgo_auth_keyring_add_retired(ForgoAuthKeyring *ring, const char *kid);

/* What the keyring looked like, to see cheaply whether it was written since */
typedef struct {
  long long inode, size, seconds, nanoseconds;
} ForgoAuthKeyringStamp;

ForgoAuthKeyringStamp forgo_auth_keyring_stamp(const char *dir);

#endif /* FORGO_AUTH_KEYRING_H */
