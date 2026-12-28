/*
    forgo_crypto.h
    --------------
    The cryptography forgo uses: SHA-256, SHA-512, HMAC, ChaCha20-Poly1305,
    Ed25519 and random bytes from libsodium, and here TOTP with the SHA-1 it
    needs, which libsodium hasn't got. Keys in PEM files, too.
*/

#ifndef FORGO_CRYPTO_H
#define FORGO_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* ---- SHA-1 (FIPS 180-4) — for TOTP only, not for new security uses ---- */

void forgo_crypto_sha1(const void *data, size_t len, uint8_t out[20]);

/* ---- SHA-256 (FIPS 180-4) ---- */

void forgo_crypto_sha256(const void *data, size_t len, uint8_t out[32]);

/* ---- SHA-512 (FIPS 180-4) ---- */

void forgo_crypto_sha512(const void *data, size_t len, uint8_t out[64]);

/* ---- HMAC-SHA256 (RFC 2104) ---- */

void forgo_crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                              const uint8_t *data, size_t data_len,
                              uint8_t out[32]);

/* ---- HMAC-SHA1 (RFC 2104) — for TOTP only ---- */

void forgo_crypto_hmac_sha1(const uint8_t *key, size_t key_len,
                            const uint8_t *data, size_t data_len,
                            uint8_t out[20]);

/* ---- ChaCha20-Poly1305 AEAD (RFC 8439) ---- */

/*
 * Encrypt and authenticate plaintext.
 * ciphertext must be at least pt_len bytes. tag receives 16-byte auth tag.
 * Returns 0 on success.
 */
int forgo_crypto_chacha20poly1305_seal(const uint8_t key[32],
                                       const uint8_t nonce[12],
                                       const uint8_t *plaintext, size_t pt_len,
                                       const uint8_t *aad, size_t aad_len,
                                       uint8_t *ciphertext, uint8_t tag[16]);

/*
 * Decrypt and verify ciphertext.
 * plaintext must be at least ct_len bytes.
 * Returns 0 on success, -1 if authentication fails.
 */
int forgo_crypto_chacha20poly1305_open(const uint8_t key[32],
                                       const uint8_t nonce[12],
                                       const uint8_t *ciphertext, size_t ct_len,
                                       const uint8_t *aad, size_t aad_len,
                                       const uint8_t tag[16],
                                       uint8_t *plaintext);

/*
 * Decrypt a record from before libsodium was used, when the tag wasn't the
 * standard one. Only to encrypt it anew. Returns 0, or -1 if the tag is wrong.
 */
int forgo_crypto_legacy_open(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *ciphertext, size_t ct_len,
                             const uint8_t tag[16], uint8_t *plaintext);

/* ---- TOTP (RFC 6238) ---- */

/*
 * Verify a 6-digit TOTP code with replay protection.
 * key: TOTP secret. time_now: current Unix timestamp.
 * window: number of time steps to check before/after current (1 = +-30s).
 * last_step: if >0, reject codes from time steps <= this value (replay guard).
 * matched_step: if non-NULL, set to the time step that matched on success.
 * Returns 0 if code is valid, -1 if not.
 */
int forgo_crypto_totp_verify(const uint8_t *key, size_t key_len,
                             uint64_t time_now, int window,
                             const char *code_str, uint64_t last_step,
                             uint64_t *matched_step);

/*
 * Generate the current TOTP code.
 * out must be at least 7 bytes (6 digits + NUL).
 * Returns 0 on success.
 */
int forgo_crypto_totp_generate(const uint8_t *key, size_t key_len,
                               uint64_t time_now, char out[7]);

/* ---- CSPRNG ---- */

/*
 * Fill buf with len cryptographically secure random bytes.
 * Returns 0. Aborts if there are none to be had.
 */
int forgo_crypto_random_bytes(void *buf, size_t len);

/* Close the source of random bytes, where it is a file (macOS); the next use
   opens it again. For a child process, before it closes every file it has: a
   connection that got the same number would be read for them. */
void forgo_crypto_random_close(void);

/* ---- Keys as text ---- */

/*
 * Read a 32-byte key in base64, of either alphabet, padded or not.
 * Returns 0, or -1 if it isn't exactly that.
 */
int forgo_crypto_key_from_base64(const char *text, uint8_t key[32]);

/*
 * Save text in a file that only its owner can read: whole, or not at all.
 * Returns 0 on success, -1 on error, with errno.
 */
int forgo_crypto_save_private(const char *path, const char *text);

/* ---- Constant-time comparison ---- */

/*
 * Returns 0 if the first len bytes of a and b are equal, non-zero otherwise.
 * Runs in constant time regardless of content.
 */
int forgo_crypto_constant_time_cmp(const void *a, const void *b, size_t len);

/* ---- Secure memory wipe ---- */

void forgo_crypto_wipe(void *buf, size_t len);

/* ---- Ed25519 (RFC 8032 / RFC 8037) ---- */

#define FORGO_CRYPTO_ED25519_SEED_LEN 32
#define FORGO_CRYPTO_ED25519_PUBKEY_LEN 32
#define FORGO_CRYPTO_ED25519_SIG_LEN 64

typedef struct {
  uint8_t seed[32];     /* 32-byte private seed */
  uint8_t pubkey[32];   /* 32-byte public key */
  uint8_t expanded[64]; /* both, as libsodium wants them to sign */
} ForgoEd25519Key;

/*
 * Generate a new Ed25519 keypair from random seed.
 * Returns 0 on success.
 */
int forgo_crypto_ed25519_keygen(ForgoEd25519Key *key);

/*
 * Derive keypair from a known 32-byte seed.
 * Returns 0 on success.
 */
int forgo_crypto_ed25519_from_seed(ForgoEd25519Key *key,
                                   const uint8_t seed[32]);

/*
 * Load Ed25519 private key from PKCS#8 PEM file.
 * Returns 0 on success, -1 on error.
 */
int forgo_crypto_ed25519_load_pem(ForgoEd25519Key *key, const char *path);

/* The same, from the text of such a file. */
int forgo_crypto_ed25519_from_pem(ForgoEd25519Key *key, const char *text);

/*
 * Save Ed25519 private key as PKCS#8 PEM file, for its owner only.
 * Returns 0 on success, -1 on error.
 */
int forgo_crypto_ed25519_save_pem(const ForgoEd25519Key *key, const char *path);

/*
 * Sign a message with Ed25519.
 * Returns 0 on success.
 */
int forgo_crypto_ed25519_sign(const ForgoEd25519Key *key, const void *msg,
                              size_t len, uint8_t sig[64]);

/*
 * Verify an Ed25519 signature.
 * Returns 0 if valid, non-zero if invalid.
 */
int forgo_crypto_ed25519_verify(const uint8_t pubkey[32], const void *msg,
                                size_t len, const uint8_t sig[64]);

#endif /* FORGO_CRYPTO_H */
