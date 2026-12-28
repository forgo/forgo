/*
    forgo_json.c
    ------------
    Lightweight JSON parsing and serialization.
*/

#include "forgo_json.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

/* ========================================================================= */
/*  JSON Parsing                                                             */
/* ========================================================================= */

const char *forgo_json_skip_ws(const char *p) {
  while (*p && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))
    p++;
  return p;
}

static int hex4(const char *p, unsigned *out) {
  *out = 0;
  for (int i = 0; i < 4; i++) {
    char c = p[i];
    int v = c >= '0' && c <= '9'   ? c - '0'
            : c >= 'a' && c <= 'f' ? c - 'a' + 10
            : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                   : -1;
    if (v < 0)
      return -1;
    *out = *out << 4 | (unsigned)v;
  }
  return 0;
}

/* The character after "\u", which may be two of them (a surrogate pair), in
   UTF-8. Returns how many bytes, or 0 if it isn't one, or is NUL. */
static int unicode_escape(const char **p, char out[4]) {
  unsigned c, low;
  if (hex4(*p, &c) != 0 || c == 0)
    return 0;
  *p += 4;
  if (c >= 0xd800 && c < 0xe000) {
    if (c >= 0xdc00 || (*p)[0] != '\\' || (*p)[1] != 'u' ||
        hex4(*p + 2, &low) != 0 || low < 0xdc00 || low >= 0xe000)
      return 0;
    *p += 6;
    c = 0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00);
  }
  if (c < 0x80) {
    out[0] = (char)c;
    return 1;
  }
  int n = c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
  for (int i = n - 1; i > 0; i--, c >>= 6)
    out[i] = (char)(0x80 | (c & 0x3f));
  out[0] = (char)((n == 2 ? 0xc0 : n == 3 ? 0xe0 : 0xf0) | c);
  return n;
}

static const char *read_str(const char *p, char *out, size_t cap, int *full) {
  p = forgo_json_skip_ws(p);
  if (*p != '"')
    return NULL;
  p++;
  size_t i = 0;
  *full = 0;
  while (*p && *p != '"') {
    char c[4] = {*p++};
    int n = 1;
    if (c[0] == '\\') {
      const char *plain = "\"\\/bfnrt", *is = "\"\\/\b\f\n\r\t", *at;
      if (*p == 'u') {
        p++;
        n = unicode_escape(&p, c);
      } else if (*p && (at = strchr(plain, *p))) {
        c[0] = is[at - plain];
        p++;
      } else {
        n = 0;
      }
      if (n == 0) {
        out[0] = '\0';
        return NULL;
      }
    }
    /* What doesn't fit is left out, by whole characters */
    if (!*full && i + (size_t)n < cap) {
      memcpy(out + i, c, (size_t)n);
      i += (size_t)n;
    } else {
      *full = 1;
    }
  }
  out[i] = '\0';
  if (*p != '"') {
    out[0] = '\0';
    return NULL;
  }
  return p + 1;
}

const char *forgo_json_str(const char *p, char *out, size_t cap) {
  int full;
  return read_str(p, out, cap, &full);
}

int forgo_json_text(const char *value, char *out, size_t cap) {
  int full = 0;
  if (!read_str(value, out, cap, &full)) {
    out[0] = '\0';
    return FORGO_JSON_WRONG_TYPE;
  }
  return full ? FORGO_JSON_TOO_LONG : 0;
}

/* Whether a value ends here, and doesn't go on as something else */
static int value_ends(const char *p) {
  return !*p || strchr(" \t\r\n,}]", *p) != NULL;
}

const char *forgo_json_int(const char *p, int *out) {
  p = forgo_json_skip_ws(p);
  int neg = *p == '-';
  p += neg;
  long long val = 0;
  size_t digits = strspn(p, "0123456789");
  for (size_t i = 0; i < digits && val <= INT_MAX; i++)
    val = val * 10 + (p[i] - '0');
  if (digits == 0 || val > INT_MAX || !value_ends(p + digits))
    return NULL;
  *out = neg ? (int)-val : (int)val;
  return p + digits;
}

const char *forgo_json_bool(const char *p, int *out) {
  p = forgo_json_skip_ws(p);
  int yes = strncmp(p, "true", 4) == 0;
  if (!yes && strncmp(p, "false", 5) != 0)
    return NULL;
  p += yes ? 4 : 5;
  if (!value_ends(p))
    return NULL;
  *out = yes;
  return p;
}

/* Past the string that begins at p */
static const char *skip_str(const char *p) {
  for (p++; *p && *p != '"'; p++)
    if (*p == '\\' && p[1])
      p++;
  return *p ? p + 1 : p;
}

const char *forgo_json_skip(const char *p) {
  p = forgo_json_skip_ws(p);
  if (*p == '"')
    return skip_str(p);
  if (*p == '{' || *p == '[') {
    int depth = 0;
    while (*p) {
      if (*p == '"') {
        p = skip_str(p);
        continue;
      }
      if (*p == '{' || *p == '[')
        depth++;
      else if (*p == '}' || *p == ']')
        depth--;
      p++;
      if (depth == 0)
        return p;
    }
    return p;
  }
  /* number, bool, null */
  while (*p && *p != ',' && *p != '}' && *p != ']' &&
         !isspace((unsigned char)*p))
    p++;
  return p;
}

const char *forgo_json_first(const char *list) {
  if (*list != '[')
    return NULL;
  const char *p = forgo_json_skip_ws(list + 1);
  return *p == ']' ? NULL : p;
}

const char *forgo_json_next(const char *p) {
  p = forgo_json_skip_ws(forgo_json_skip(p));
  if (*p == ']')
    return NULL;
  /* Without a comma it isn't a list: "" is no element and not the end */
  return *p == ',' ? forgo_json_skip_ws(p + 1) : p + strlen(p);
}

int forgo_json_next_member(const char **p, char *key, size_t cap) {
  const char *at =
      forgo_json_skip_ws(**p == '{' && !key[0] ? *p + 1 : forgo_json_skip(*p));
  if (key[0]) {
    if (*at == ',')
      at = forgo_json_skip_ws(at + 1);
    else if (*at != '}')
      return -1;
  }
  if (*at == '}')
    return 0;
  at = forgo_json_str(at, key, cap);
  if (!at || !key[0] || *(at = forgo_json_skip_ws(at)) != ':')
    return -1;
  *p = forgo_json_skip_ws(at + 1);
  return 1;
}

/* Past a valid value, or NULL */
static const char *valid_value(const char *p, int depth) {
  p = forgo_json_skip_ws(p);
  if (*p == '"') {
    char none[1];
    return forgo_json_str(p, none, sizeof(none));
  }
  if (*p == '{' || *p == '[') {
    char open = *p, close = open == '{' ? '}' : ']';
    if (depth == 0)
      return NULL;
    p = forgo_json_skip_ws(p + 1);
    if (*p == close)
      return p + 1;
    for (;;) {
      if (open == '{') {
        if (*p != '"' || !(p = valid_value(p, 0)) ||
            *(p = forgo_json_skip_ws(p)) != ':')
          return NULL;
        p++;
      }
      if (!(p = valid_value(p, depth - 1)))
        return NULL;
      p = forgo_json_skip_ws(p);
      if (*p == close)
        return p + 1;
      if (*p != ',')
        return NULL;
      p = forgo_json_skip_ws(p + 1);
    }
  }
  static const char *const WORDS[] = {"true", "false", "null"};
  for (int i = 0; i < 3; i++)
    if (strncmp(p, WORDS[i], strlen(WORDS[i])) == 0)
      return p + strlen(WORDS[i]);
  size_t sign = *p == '-', digits = strspn(p + sign, "0123456789");
  return digits
             ? p + sign + digits + strspn(p + sign + digits, ".eE+-0123456789")
             : NULL;
}

/* Whether all of it is UTF-8 (RFC 3629): JSON is nothing else */
static int is_utf8(const char *text) {
  const unsigned char *p = (const unsigned char *)text;
  while (*p) {
    unsigned char c = *p++;
    int more = c < 0x80                 ? 0
               : c >= 0xc2 && c <= 0xdf ? 1
               : (c & 0xf0) == 0xe0     ? 2
               : c >= 0xf0 && c <= 0xf4 ? 3
                                        : -1;
    if (more < 0 || (c == 0xe0 && *p < 0xa0) || (c == 0xed && *p > 0x9f) ||
        (c == 0xf0 && *p < 0x90) || (c == 0xf4 && *p > 0x8f))
      return 0;
    for (; more > 0; more--)
      if ((*p++ & 0xc0) != 0x80)
        return 0;
  }
  return 1;
}

int forgo_json_is_object(const char *text) {
  if (!is_utf8(text))
    return 0;
  text = forgo_json_skip_ws(text);
  if (*text != '{')
    return 0;
  text = valid_value(text, 32);
  return text && !*forgo_json_skip_ws(text);
}

const char *forgo_json_find(const char *p, const char *key) {
  p = forgo_json_skip_ws(p);
  if (*p != '{')
    return NULL;
  p++;

  while (*p) {
    p = forgo_json_skip_ws(p);
    if (*p == '}')
      return NULL;
    if (*p == ',') {
      p++;
      continue;
    }

    /* Read key */
    char k[256];
    const char *after_key = forgo_json_str(p, k, sizeof(k));
    if (!after_key)
      return NULL;
    p = forgo_json_skip_ws(after_key);
    if (*p != ':')
      return NULL;
    p++;
    p = forgo_json_skip_ws(p);

    if (strcmp(k, key) == 0)
      return p;

    /* Skip value */
    p = forgo_json_skip(p);
  }
  return NULL;
}

/* ---- Convenience wrappers ---- */

int forgo_json_find_string(const char *obj, const char *key, char *out,
                           size_t cap) {
  const char *v = forgo_json_find(obj, key);
  if (!v) {
    out[0] = '\0';
    return -1;
  }
  if (!forgo_json_str(v, out, cap)) {
    out[0] = '\0';
    return -1;
  }
  return 0;
}

int forgo_json_find_text(const char *obj, const char *key, char *out,
                         size_t cap) {
  const char *v = forgo_json_find(obj, key);
  if (v)
    return forgo_json_text(v, out, cap);
  out[0] = '\0';
  return -1;
}

int forgo_json_find_int(const char *obj, const char *key, int *out) {
  const char *v = forgo_json_find(obj, key);
  if (!v)
    return -1;
  return forgo_json_int(v, out) ? 0 : FORGO_JSON_WRONG_TYPE;
}

int forgo_json_find_flag(const char *obj, const char *key, int *out) {
  const char *v = forgo_json_find(obj, key);
  if (!v)
    return -1;
  return forgo_json_bool(v, out) ? 0 : FORGO_JSON_WRONG_TYPE;
}

int forgo_json_find_bool(const char *obj, const char *key, int def) {
  const char *v = forgo_json_find(obj, key);
  if (!v)
    return def;
  int val;
  if (!forgo_json_bool(v, &val))
    return def;
  return val;
}

/* ========================================================================= */
/*  JSON Writer                                                              */
/* ========================================================================= */

void forgo_json_writer_init(ForgoJsonWriter *w, char *buf, size_t cap) {
  w->buf = buf;
  w->cap = cap;
  w->len = 0;
  w->need_comma = 0;
  w->truncated = 0;
  if (cap > 0)
    buf[0] = '\0';
}

/* Append raw string, NUL-terminate, no-op if full */
void forgo_json_write_raw(ForgoJsonWriter *w, const char *s) {
  while (*s && w->len < w->cap - 1)
    w->buf[w->len++] = *s++;
  w->buf[w->len] = '\0';
  if (*s)
    w->truncated = 1;
}

int forgo_json_writer_ok(const ForgoJsonWriter *w) {
  return !w->truncated;
}

void forgo_json_write_obj_open(ForgoJsonWriter *w) {
  if (w->need_comma)
    forgo_json_write_raw(w, ",");
  forgo_json_write_raw(w, "{");
  w->need_comma = 0;
}

void forgo_json_write_obj_close(ForgoJsonWriter *w) {
  forgo_json_write_raw(w, "}");
  w->need_comma = 1;
}

void forgo_json_write_arr_open(ForgoJsonWriter *w) {
  if (w->need_comma)
    forgo_json_write_raw(w, ",");
  forgo_json_write_raw(w, "[");
  w->need_comma = 0;
}

void forgo_json_write_arr_close(ForgoJsonWriter *w) {
  forgo_json_write_raw(w, "]");
  w->need_comma = 1;
}

void forgo_json_write_key(ForgoJsonWriter *w, const char *key) {
  if (w->need_comma)
    forgo_json_write_raw(w, ",");
  forgo_json_write_raw(w, "\"");
  forgo_json_write_raw(w, key);
  forgo_json_write_raw(w, "\":");
  w->need_comma = 0;
}

/* Write a JSON-escaped string value */
void forgo_json_write_str(ForgoJsonWriter *w, const char *val) {
  if (w->need_comma)
    forgo_json_write_raw(w, ",");
  forgo_json_write_raw(w, "\"");
  if (val) {
    while (*val && w->len < w->cap - 1) {
      if (*val == '"' || *val == '\\') {
        if (w->len + 2 >= w->cap)
          break;
        w->buf[w->len++] = '\\';
        w->buf[w->len++] = *val;
      } else if ((unsigned char)*val < 0x20) {
        /* Escape control characters per JSON spec */
        char esc = 0;
        switch (*val) {
        case '\n':
          esc = 'n';
          break;
        case '\r':
          esc = 'r';
          break;
        case '\t':
          esc = 't';
          break;
        case '\b':
          esc = 'b';
          break;
        case '\f':
          esc = 'f';
          break;
        }
        if (esc) {
          if (w->len + 2 >= w->cap)
            break;
          w->buf[w->len++] = '\\';
          w->buf[w->len++] = esc;
        } else {
          /* \u00XX for other control chars */
          if (w->len + 6 >= w->cap)
            break;
          static const char hex[] = "0123456789abcdef";
          w->buf[w->len++] = '\\';
          w->buf[w->len++] = 'u';
          w->buf[w->len++] = '0';
          w->buf[w->len++] = '0';
          w->buf[w->len++] = hex[((unsigned char)*val >> 4) & 0xf];
          w->buf[w->len++] = hex[(unsigned char)*val & 0xf];
        }
      } else {
        w->buf[w->len++] = *val;
      }
      val++;
    }
    w->buf[w->len] = '\0';
    if (*val)
      w->truncated = 1;
  }
  forgo_json_write_raw(w, "\"");
  w->need_comma = 1;
}

void forgo_json_write_int(ForgoJsonWriter *w, int val) {
  if (w->need_comma)
    forgo_json_write_raw(w, ",");
  char tmp[32];
  snprintf(tmp, sizeof(tmp), "%d", val);
  forgo_json_write_raw(w, tmp);
  w->need_comma = 1;
}

void forgo_json_write_long(ForgoJsonWriter *w, long val) {
  if (w->need_comma)
    forgo_json_write_raw(w, ",");
  char tmp[32];
  snprintf(tmp, sizeof(tmp), "%ld", val);
  forgo_json_write_raw(w, tmp);
  w->need_comma = 1;
}

void forgo_json_write_bool(ForgoJsonWriter *w, int val) {
  if (w->need_comma)
    forgo_json_write_raw(w, ",");
  forgo_json_write_raw(w, val ? "true" : "false");
  w->need_comma = 1;
}

/* Key-value shortcuts */

void forgo_json_write_kv_str(ForgoJsonWriter *w, const char *key,
                             const char *val) {
  forgo_json_write_key(w, key);
  forgo_json_write_str(w, val);
}

void forgo_json_write_kv_int(ForgoJsonWriter *w, const char *key, int val) {
  forgo_json_write_key(w, key);
  forgo_json_write_int(w, val);
}

void forgo_json_write_kv_long(ForgoJsonWriter *w, const char *key, long val) {
  forgo_json_write_key(w, key);
  forgo_json_write_long(w, val);
}

void forgo_json_write_kv_bool(ForgoJsonWriter *w, const char *key, int val) {
  forgo_json_write_key(w, key);
  forgo_json_write_bool(w, val);
}

void forgo_json_write_words(ForgoJsonWriter *w, const char *key,
                            const char *list) {
  forgo_json_write_key(w, key);
  forgo_json_write_arr_open(w);
  while (*(list += strspn(list, " "))) {
    char word[256];
    size_t len = strcspn(list, " ");
    if (len >= sizeof(word)) {
      w->truncated = 1;
      break;
    }
    memcpy(word, list, len);
    word[len] = '\0';
    forgo_json_write_str(w, word);
    list += len;
  }
  forgo_json_write_arr_close(w);
}
