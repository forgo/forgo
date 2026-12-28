/*
    pem.c
    --------
    Ed25519 private keys in PEM files, without an ASN.1 parser: as PKCS#8 one
    is always a fixed prefix of 16 bytes and the 32-byte seed.
*/

#define _POSIX_C_SOURCE 200809L

#include "forgo_crypto.h"

#include <fcntl.h>
#include <sodium.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Fixed 16-byte PKCS#8 DER prefix for Ed25519 private keys */
static const uint8_t ed25519_pkcs8_prefix[16] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
    0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};

#define PEM_BEGIN "-----BEGIN PRIVATE KEY-----"
#define PEM_END "-----END PRIVATE KEY-----"

int forgo_crypto_ed25519_from_pem(ForgoEd25519Key *key, const char *text) {
  int rc = -1;
  uint8_t der[48];
  size_t der_len = 0;
  const char *begin = strstr(text, PEM_BEGIN);
  const char *end = strstr(text, PEM_END);
  if (begin && end && end > begin) {
    begin += strlen(PEM_BEGIN);
    if (sodium_base642bin(der, sizeof(der), begin, (size_t)(end - begin),
                          " \t\r\n", &der_len, NULL,
                          sodium_base64_VARIANT_ORIGINAL) == 0 &&
        der_len == sizeof(der) &&
        memcmp(der, ed25519_pkcs8_prefix, sizeof(ed25519_pkcs8_prefix)) == 0)
      rc = forgo_crypto_ed25519_from_seed(key, der + 16);
  }
  sodium_memzero(der, sizeof(der));
  return rc;
}

int forgo_crypto_ed25519_load_pem(ForgoEd25519Key *key, const char *path) {
  FILE *f = fopen(path, "r");
  if (!f)
    return -1;
  struct stat st;
  if (fstat(fileno(f), &st) == 0 && S_ISREG(st.st_mode) &&
      (st.st_mode & S_IRWXO))
    fprintf(stderr,
            "forgo_crypto: warning: anyone can read %s (mode %03o): "
            "chmod 600 it\n",
            path, (unsigned)(st.st_mode & 0777));

  char text[4096];
  size_t n = fread(text, 1, sizeof(text) - 1, f);
  fclose(f);
  text[n] = '\0';
  int rc = forgo_crypto_ed25519_from_pem(key, text);
  sodium_memzero(text, sizeof(text));
  return rc;
}

int forgo_crypto_save_private(const char *path, const char *text) {
  char tmp[1300];
  int n = snprintf(tmp, sizeof(tmp), "%s.%ld.tmp", path, (long)getpid());
  if (n < 0 || (size_t)n >= sizeof(tmp))
    return -1;
  unlink(tmp); /* from a process of the same number that was killed */
  int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0)
    return -1;
  size_t len = strlen(text);
  int ok = 1;
  for (size_t done = 0; ok && done < len;) {
    ssize_t w = write(fd, text + done, len - done);
    ok = w > 0;
    done += ok ? (size_t)w : 0;
  }
  ok = ok && fsync(fd) == 0;
  ok = close(fd) == 0 && ok;
  if (ok && rename(tmp, path) == 0)
    return 0;
  unlink(tmp);
  return -1;
}

int forgo_crypto_ed25519_save_pem(const ForgoEd25519Key *key,
                                  const char *path) {
  uint8_t der[48];
  memcpy(der, ed25519_pkcs8_prefix, 16);
  memcpy(der + 16, key->seed, 32);
  char b64[sodium_base64_ENCODED_LEN(48, sodium_base64_VARIANT_ORIGINAL)];
  sodium_bin2base64(b64, sizeof(b64), der, sizeof(der),
                    sodium_base64_VARIANT_ORIGINAL);
  char text[256];
  snprintf(text, sizeof(text), "%s\n%s\n%s\n", PEM_BEGIN, b64, PEM_END);
  int rc = forgo_crypto_save_private(path, text);
  sodium_memzero(der, sizeof(der));
  sodium_memzero(b64, sizeof(b64));
  sodium_memzero(text, sizeof(text));
  return rc;
}
