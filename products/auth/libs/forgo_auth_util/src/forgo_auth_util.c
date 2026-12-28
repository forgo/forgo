/*
    forgo_auth_util.c
    ------------
    Auth-specific utility implementations: FNV-1a, email normalization,
    constant-time comparison.
*/

#define _POSIX_C_SOURCE 200809L

#include "forgo_auth_util.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ========================================================================= */
/*  FNV-1a Hash                                                              */
/* ========================================================================= */

uint32_t forgo_auth_util_fnv1a(const char *key) {
  uint32_t h = 2166136261u;
  while (*key) {
    h ^= (uint8_t)*key++;
    h *= 16777619u;
  }
  return h;
}

/* ========================================================================= */
/*  Email Normalization                                                      */
/* ========================================================================= */

/* The length of the character at p if it is one to print, in UTF-8, or 0. */
static int printable(const unsigned char *p) {
  static const unsigned least[] = {0, 0x80, 0x800, 0x10000};
  if (*p < 0x80)
    return *p >= 0x20 && *p != 0x7f;
  int more = (*p & 0xe0) == 0xc0   ? 1
             : (*p & 0xf0) == 0xe0 ? 2
             : (*p & 0xf8) == 0xf0 ? 3
                                   : 0;
  if (!more)
    return 0;
  unsigned c = *p & (0x3f >> more);
  for (int i = 1; i <= more; i++) {
    if ((p[i] & 0xc0) != 0x80) /* the end of the string, too */
      return 0;
    c = c << 6 | (p[i] & 0x3f);
  }
  if (c < least[more] || c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff) ||
      (c >= 0x80 && c < 0xa0))
    return 0;
  return more + 1;
}

int forgo_auth_util_is_plain_text(const char *s) {
  const unsigned char *p = (const unsigned char *)s;
  while (*p) {
    int n = printable(p);
    if (n == 0)
      return 0;
    p += n;
  }
  return 1;
}

void forgo_auth_util_clean_text(char *s) {
  while (*s) {
    int n = printable((const unsigned char *)s);
    if (n == 0)
      *s = '?';
    s += n ? n : 1;
  }
}

int forgo_auth_util_is_email(const char *s) {
  int ats = 0;
  size_t len = strlen(s);
  if (len < 3 || len > 254 || s[0] == '@' || s[len - 1] == '@')
    return 0;
  for (const char *p = s; *p; p++) {
    unsigned char c = (unsigned char)*p;
    if (c <= 0x20 || c >= 0x7f || strchr("<>()[]\\,;:\"", c))
      return 0;
    ats += c == '@';
  }
  return ats == 1;
}

int forgo_auth_util_normalize_email(const char *raw, char *out, size_t cap) {
  if (!raw || !out || cap < 4 || !forgo_auth_util_is_email(raw))
    return -1;

  size_t len = strlen(raw);
  if (len == 0 || len >= cap)
    return -1;

  /* Find last '@' */
  const char *at = NULL;
  for (size_t i = len; i > 0; i--) {
    if (raw[i - 1] == '@') {
      at = &raw[i - 1];
      break;
    }
  }
  if (!at || at == raw || at[1] == '\0')
    return -1;

  /* Copy and lowercase into a working buffer */
  char buf[512];
  if (len >= sizeof(buf))
    return -1;
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)raw[i];
    buf[i] = (char)(c >= 'A' && c <= 'Z' ? c + 32 : c);
  }
  buf[len] = '\0';

  /* Split at the last '@' */
  size_t at_pos = (size_t)(at - raw);
  char local[256];
  char domain[256];
  if (at_pos >= sizeof(local) || (len - at_pos - 1) >= sizeof(domain))
    return -1;
  memcpy(local, buf, at_pos);
  local[at_pos] = '\0';
  memcpy(domain, buf + at_pos + 1, len - at_pos - 1);
  domain[len - at_pos - 1] = '\0';

  /* Domain alias: googlemail.com -> gmail.com */
  if (strcmp(domain, "googlemail.com") == 0)
    memcpy(domain, "gmail.com\0", 10);

  /* Gmail dot stripping */
  if (strcmp(domain, "gmail.com") == 0) {
    char tmp[256];
    size_t j = 0;
    for (size_t i = 0; local[i] && j < sizeof(tmp) - 1; i++) {
      if (local[i] != '.')
        tmp[j++] = local[i];
    }
    tmp[j] = '\0';
    memcpy(local, tmp, j + 1);
  }

  /* Plus-address stripping (all domains) */
  for (size_t i = 0; local[i]; i++) {
    if (local[i] == '+') {
      local[i] = '\0';
      break;
    }
  }

  /* Reassemble */
  size_t local_len = strlen(local);
  size_t domain_len = strlen(domain);
  if (local_len + 1 + domain_len >= cap)
    return -1;

  memcpy(out, local, local_len);
  out[local_len] = '@';
  memcpy(out + local_len + 1, domain, domain_len);
  out[local_len + 1 + domain_len] = '\0';
  return 0;
}

/* ========================================================================= */
/*  Username Validation                                                      */
/* ========================================================================= */

int forgo_auth_util_validate_username(const char *username, char *reason_out,
                                      size_t reason_cap) {
  if (!username || !*username) {
    if (reason_out)
      snprintf(reason_out, reason_cap, "username required");
    return -1;
  }
  size_t len = strlen(username);
  if (len > 32) {
    if (reason_out)
      snprintf(reason_out, reason_cap, "must be 1-32 characters");
    return -1;
  }
  if (username[0] < 'a' || username[0] > 'z') {
    if (reason_out)
      snprintf(reason_out, reason_cap, "must start with a lowercase letter");
    return -1;
  }
  for (size_t i = 0; i < len; i++) {
    char c = username[i];
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) {
      if (reason_out)
        snprintf(reason_out, reason_cap,
                 "only lowercase letters, digits, and underscores");
      return -1;
    }
  }
  if (username[len - 1] == '_') {
    if (reason_out)
      snprintf(reason_out, reason_cap, "must not end with an underscore");
    return -1;
  }
  /* Reject consecutive underscores */
  for (size_t i = 1; i < len; i++) {
    if (username[i] == '_' && username[i - 1] == '_') {
      if (reason_out)
        snprintf(reason_out, reason_cap,
                 "must not contain consecutive underscores");
      return -1;
    }
  }
  return 0;
}

/* ========================================================================= */
/*  Constant-Time Comparison                                                 */
/* ========================================================================= */

int forgo_auth_util_constant_time_compare(const void *a, const void *b,
                                          size_t len) {
  const volatile uint8_t *x = a;
  const volatile uint8_t *y = b;
  volatile uint8_t result = 0;
  for (size_t i = 0; i < len; i++)
    result |= x[i] ^ y[i];
  return result == 0 ? 0 : -1;
}

/* ========================================================================= */
/*  Addresses                                                                */
/* ========================================================================= */

/* Parse an address to 16 bytes, an IPv4 one as ::ffff:a.b.c.d. */
static int parse_ip(const char *s, uint8_t out[16]) {
  static const uint8_t mapped[12] = {[10] = 0xff, [11] = 0xff};
  if (inet_pton(AF_INET6, s, out) == 1)
    return 0;
  memcpy(out, mapped, 12);
  return inet_pton(AF_INET, s, out + 12) == 1 ? 0 : -1;
}

int forgo_auth_util_ip_in(const char *ip, const char *list) {
  uint8_t addr[16], net[16];
  int found = 0;
  if (parse_ip(ip, addr) != 0)
    return -1;
  for (const char *p = list; *p;) {
    p += strspn(p, " ,");
    size_t len = strcspn(p, " ,");
    if (len == 0)
      break;
    char item[64];
    if (len >= sizeof(item))
      return -1;
    memcpy(item, p, len);
    item[len] = '\0';
    p += len;

    char *slash = strchr(item, '/');
    if (slash)
      *slash = '\0';
    if (parse_ip(item, net) != 0)
      return -1;
    int bits = 128;
    if (slash) {
      int most = strchr(item, ':') ? 128 : 32;
      char *end;
      long n = strtol(slash + 1, &end, 10);
      if (slash[1] < '0' || slash[1] > '9' || *end || n > most)
        return -1;
      bits = (int)n + 128 - most;
    }
    int whole = bits / 8;
    uint8_t mask = (uint8_t)(0xff00 >> (bits % 8));
    if (memcmp(addr, net, (size_t)whole) == 0 &&
        (whole == 16 || ((addr[whole] ^ net[whole]) & mask) == 0))
      found = 1;
  }
  return found;
}

/* Tidy an entry of X-Forwarded-For: some add a port, or write [::1]. */
static int forwarded_entry(const char *s, size_t len, char *out, size_t cap) {
  while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t'))
    len--;
  while (len > 0 && (*s == ' ' || *s == '\t'))
    s++, len--;
  if (len >= cap)
    return -1;
  memcpy(out, s, len);
  out[len] = '\0';
  if (out[0] == '[') {
    char *end = strchr(out, ']');
    if (!end)
      return -1;
    *end = '\0';
    memmove(out, out + 1, strlen(out));
  } else {
    char *colon = strchr(out, ':');
    if (colon && !strchr(colon + 1, ':'))
      *colon = '\0';
  }
  uint8_t ip[16];
  return parse_ip(out, ip);
}

void forgo_auth_util_client_ip(const char *peer, const char *forwarded_for,
                               const char *trusted, char *out, size_t cap) {
  snprintf(out, cap, "%s", peer);
  size_t end = forwarded_for ? strlen(forwarded_for) : 0;
  while (end > 0 && forgo_auth_util_ip_in(out, trusted) == 1) {
    size_t begin = end;
    while (begin > 0 && forwarded_for[begin - 1] != ',')
      begin--;
    char ip[64];
    if (forwarded_entry(forwarded_for + begin, end - begin, ip, sizeof(ip)) !=
        0)
      return;
    snprintf(out, cap, "%s", ip);
    end = begin > 0 ? begin - 1 : 0;
  }
}

int forgo_auth_util_add_word(char *list, size_t cap, const char *word) {
  size_t have = strlen(list), len = strlen(word), space = have > 0;
  if (have + space + len >= cap)
    return -1;
  if (space)
    list[have++] = ' ';
  memcpy(list + have, word, len + 1);
  return 0;
}
