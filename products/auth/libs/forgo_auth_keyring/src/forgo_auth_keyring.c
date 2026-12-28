/*
    forgo_auth_keyring.c
    --------------------
    See forgo_auth_keyring.h.
*/

#define _GNU_SOURCE /* flock */

#include "forgo_auth_keyring.h"

#include "forgo_crypto.h"
#include "forgo_json.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define PATH_LEN 1280

static void path_of(char out[PATH_LEN], const char *dir, const char *name) {
  snprintf(out, PATH_LEN, "%s/%s", dir, name);
}

static void pem_path(char out[PATH_LEN], const char *dir, const char *kid) {
  snprintf(out, PATH_LEN, "%s/key-%s.pem", dir, kid);
}

int forgo_auth_keyring_lock(const char *dir) {
  char path[PATH_LEN];
  mkdir(dir, 0700);
  path_of(path, dir, ".lock");
  int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (fd < 0)
    return -1;
  while (flock(fd, LOCK_EX) != 0)
    if (errno != EINTR) {
      close(fd);
      return -1;
    }
  return fd;
}

void forgo_auth_keyring_unlock(int lock) {
  close(lock);
}

int forgo_auth_keyring_is_retired(const ForgoAuthKeyring *ring,
                                  const char *kid) {
  for (int i = 0; i < ring->num_retired; i++)
    if (strcmp(ring->retired[i], kid) == 0)
      return 1;
  return 0;
}

void forgo_auth_keyring_add_retired(ForgoAuthKeyring *ring, const char *kid) {
  if (ring->num_retired == FORGO_AUTH_KEYRING_RETIRED) {
    memmove(ring->retired[0], ring->retired[1],
            sizeof(ring->retired) - sizeof(ring->retired[0]));
    ring->num_retired--;
  }
  snprintf(ring->retired[ring->num_retired++], sizeof(ring->retired[0]), "%s",
           kid);
}

/* A key ID goes into a file name */
static int is_kid(const char *s) {
  return strlen(s) == 16 && strspn(s, "0123456789abcdef") == 16;
}

/* One entry. Returns 0, or -1 with the reason written. */
static int read_entry(const char *dir, const char *entry,
                      ForgoAuthKeyring *ring) {
  char kid[32], status[16], got[17], path[PATH_LEN];
  if (forgo_json_find_string(entry, "kid", kid, sizeof(kid)) != 0 ||
      forgo_json_find_string(entry, "status", status, sizeof(status)) != 0 ||
      !is_kid(kid)) {
    fprintf(stderr, "forgo: keyring: an entry isn't a key\n");
    return -1;
  }
  if (strcmp(status, "retired") == 0) {
    forgo_auth_keyring_add_retired(ring, kid);
    return 0;
  }
  int active = strcmp(status, "active") == 0;
  if (!active && strcmp(status, "verify_only") != 0) {
    fprintf(stderr, "forgo: keyring: key %s has an unknown status\n", kid);
    return -1;
  }
  if (ring->n == FORGO_AUTH_OAUTH_MAX_KEYS) {
    fprintf(stderr, "forgo: keyring: more than %d keys\n",
            FORGO_AUTH_OAUTH_MAX_KEYS);
    return -1;
  }
  ForgoAuthOAuthKey *k = &ring->keys[ring->n];
  pem_path(path, dir, kid);
  if (forgo_crypto_ed25519_load_pem(&k->key, path) != 0) {
    fprintf(stderr, "forgo: keyring: %s can't be read\n", path);
    return -1;
  }
  forgo_auth_oauth_key_id(&k->key, got);
  if (strcmp(got, kid) != 0) {
    fprintf(stderr, "forgo: keyring: %s has another key, %s\n", path, got);
    return -1;
  }
  int created = 0;
  forgo_json_find_int(entry, "created_at", &created);
  k->active = active;
  k->created_at = created;
  ring->n++;
  return 0;
}

int forgo_auth_keyring_read(const char *dir, ForgoAuthKeyring *ring) {
  memset(ring, 0, sizeof(*ring));
  char path[PATH_LEN];
  path_of(path, dir, "keyring.json");
  FILE *f = fopen(path, "r");
  if (!f) {
    if (errno == ENOENT)
      return 0;
    fprintf(stderr, "forgo: keyring: %s: %s\n", path, strerror(errno));
    return -1;
  }
  const size_t cap = 65536;
  char *text = malloc(cap);
  size_t n = text ? fread(text, 1, cap - 1, f) : 0;
  int failed = !text || ferror(f) || n == cap - 1;
  fclose(f);
  if (text)
    text[n] = '\0';

  const char *p = failed ? NULL : forgo_json_find(text, "signing_keys");
  failed = !p || *p != '[';
  if (!failed)
    p = forgo_json_skip_ws(p + 1);
  while (!failed && *p == '{') {
    failed = read_entry(dir, p, ring) != 0;
    p = forgo_json_skip_ws(forgo_json_skip(p));
    if (*p == ',')
      p = forgo_json_skip_ws(p + 1);
  }
  failed = failed || *p != ']';
  free(text);

  int active = 0;
  for (int i = 0; i < ring->n; i++)
    active += ring->keys[i].active;
  if (!failed && active == 1)
    return 1;
  fprintf(stderr, "forgo: keyring: %s can't be used\n", path);
  forgo_crypto_wipe(ring, sizeof(*ring));
  return -1;
}

int forgo_auth_keyring_write(const char *dir, const ForgoAuthKeyring *ring) {
  char path[PATH_LEN], kid[17];

  /* The keys first: what the list names is there */
  for (int i = 0; i < ring->n; i++) {
    ForgoEd25519Key old;
    forgo_auth_oauth_key_id(&ring->keys[i].key, kid);
    pem_path(path, dir, kid);
    if (access(path, F_OK) == 0 &&
        forgo_crypto_ed25519_load_pem(&old, path) == 0 &&
        memcmp(old.pubkey, ring->keys[i].key.pubkey, 32) == 0) {
      forgo_crypto_wipe(&old, sizeof(old));
      continue;
    }
    if (forgo_crypto_ed25519_save_pem(&ring->keys[i].key, path) != 0) {
      fprintf(stderr, "forgo: keyring: %s: %s\n", path, strerror(errno));
      return -1;
    }
  }

  const size_t cap = 65536;
  char *text = malloc(cap);
  if (!text)
    return -1;
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, text, cap);
  forgo_json_write_obj_open(&w);
  forgo_json_write_key(&w, "signing_keys");
  forgo_json_write_arr_open(&w);
  for (int i = 0; i < ring->n; i++) {
    forgo_auth_oauth_key_id(&ring->keys[i].key, kid);
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "kid", kid);
    forgo_json_write_kv_str(&w, "status",
                            ring->keys[i].active ? "active" : "verify_only");
    forgo_json_write_kv_long(&w, "created_at", (long)ring->keys[i].created_at);
    forgo_json_write_obj_close(&w);
  }
  for (int i = 0; i < ring->num_retired; i++) {
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "kid", ring->retired[i]);
    forgo_json_write_kv_str(&w, "status", "retired");
    forgo_json_write_obj_close(&w);
  }
  forgo_json_write_arr_close(&w);
  forgo_json_write_obj_close(&w);

  path_of(path, dir, "keyring.json");
  int rc =
      forgo_json_writer_ok(&w) ? forgo_crypto_save_private(path, text) : -1;
  if (rc != 0)
    fprintf(stderr, "forgo: keyring: %s: %s\n", path, strerror(errno));
  free(text);

  /* Nobody needs the private part of a retired key */
  for (int i = 0; rc == 0 && i < ring->num_retired; i++) {
    pem_path(path, dir, ring->retired[i]);
    unlink(path);
  }
  return rc;
}

ForgoAuthKeyringStamp forgo_auth_keyring_stamp(const char *dir) {
  char path[PATH_LEN];
  struct stat st;
  path_of(path, dir, "keyring.json");
  if (stat(path, &st) != 0)
    return (ForgoAuthKeyringStamp){0};
#ifdef __APPLE__
  long nsec = st.st_mtimespec.tv_nsec;
#else
  long nsec = st.st_mtim.tv_nsec;
#endif
  return (ForgoAuthKeyringStamp){(long long)st.st_ino, (long long)st.st_size,
                                 (long long)st.st_mtime, nsec};
}
