/*
    forgo_auth_util.h
    ------------
    Auth-specific utility functions: FNV-1a hashing, email normalization,
    and constant-time comparison.
*/

#ifndef FORGO_AUTH_UTIL_H
#define FORGO_AUTH_UTIL_H

#include <stddef.h>
#include <stdint.h>

/* ---- FNV-1a Hash ---- */

/*
 * FNV-1a 32-bit hash of a NUL-terminated string.
 */
uint32_t forgo_auth_util_fnv1a(const char *key);

/* ---- Email Normalization ---- */

/*
 * Normalize an email address for dedup hashing.
 *
 * Returns 0 on success, -1 on error (no '@', too long, etc.).
 * out must have at least cap bytes available.
 */
int forgo_auth_util_normalize_email(const char *raw, char *out, size_t cap);

/* ---- Username Validation ---- */

/*
 * Validate a username: 1-32 chars, starts with a lowercase letter,
 * only lowercase letters, digits, and underscores. Must not end with
 * an underscore.
 *
 * Returns 0 if valid. On error returns -1 and writes a human-readable
 * reason to reason_out (if non-NULL).
 */
int forgo_auth_util_validate_username(const char *username, char *reason_out,
                                      size_t reason_cap);

/* ---- Constant-Time Comparison ---- */

/*
 * Compare two buffers in constant time.
 * Returns 0 if equal, non-zero otherwise.
 */
int forgo_auth_util_constant_time_compare(const void *a, const void *b,
                                          size_t len);

/*
 * Whether s is text that can be shown and passed on: valid UTF-8 without
 * control characters. Returns 1 or 0.
 */
int forgo_auth_util_is_plain_text(const char *s);

/*
 * Whether s is an email address that can go into a mail command or header:
 * printable ASCII, one '@', and none of the characters with a meaning there.
 * Returns 1 or 0.
 */
int forgo_auth_util_is_email(const char *s);

/*
 * Whether ip is one of the addresses and networks in list, such as
 * "127.0.0.1, 10.0.0.0/8, ::1". Returns 1 or 0, or -1 if the list (or ip)
 * isn't well-formed.
 */
int forgo_auth_util_ip_in(const char *ip, const char *list);

/*
 * The address a request comes from. A proxy in trusted adds the address it was
 * asked by at the end of X-Forwarded-For; what is before that, the client may
 * have made up. So this goes back from peer, the address of the connection,
 * for as long as a trusted one says who is before it. forwarded_for may be
 * NULL.
 */
void forgo_auth_util_client_ip(const char *peer, const char *forwarded_for,
                               const char *trusted, char *out, size_t cap);

/*
 * Put a '?' in place of what isn't text: control characters, and bytes that
 * aren't UTF-8. For what clients send and logs keep.
 */
void forgo_auth_util_clean_text(char *s);

/*
 * Add a word to a list with spaces between, in a buffer of cap bytes. Returns
 * 0, or -1 and leaves the list as it was if the whole word doesn't fit: a part
 * of one could be another.
 */
int forgo_auth_util_add_word(char *list, size_t cap, const char *word);

#endif /* FORGO_AUTH_UTIL_H */
