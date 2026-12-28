#include "forgo_tpl.h"

#include <stdlib.h>
#include <string.h>

static const char *tpl_lookup(const ForgoTplVar *vars, int nvar,
                              const char *key, int klen) {
  for (int i = 0; i < nvar; i++) {
    if ((int)strlen(vars[i].key) == klen &&
        memcmp(vars[i].key, key, (size_t)klen) == 0)
      return vars[i].val;
  }
  return NULL;
}

static int tpl_truthy(const ForgoTplVar *vars, int nvar, const char *key,
                      int klen) {
  const char *val = tpl_lookup(vars, nvar, key, klen);
  return val && val[0];
}

/* Find matching closing tag. Handles nesting. Returns pointer to start of
   the closing {{/tag}}, or NULL. */
static const char *find_closing(const char *p, const char *pend,
                                const char *tag, int taglen) {
  int depth = 1;
  while (p < pend) {
    if (p[0] != '{' || p + 1 >= pend || p[1] != '{') {
      p++;
      continue;
    }
    const char *inner = p + 2;
    while (inner < pend && *inner == ' ')
      inner++;
    if (inner < pend && *inner == '#') {
      inner++;
      if (inner + taglen <= pend && strncmp(inner, tag, (size_t)taglen) == 0 &&
          (inner[taglen] == ' ' || inner[taglen] == '}'))
        depth++;
    } else if (inner < pend && *inner == '/') {
      inner++;
      if (inner + taglen <= pend && strncmp(inner, tag, (size_t)taglen) == 0) {
        depth--;
        if (depth == 0)
          return p;
      }
    }
    p++;
  }
  return NULL;
}

/* Find "}}" within [p, pend) */
static const char *find_close_braces(const char *p, const char *pend) {
  while (p + 1 < pend) {
    if (p[0] == '}' && p[1] == '}')
      return p;
    p++;
  }
  return NULL;
}

/* Internal render with explicit end pointer (tpl need not be NUL-terminated) */
static int tpl_render_n(const char *tpl, const char *tpl_end,
                        const ForgoTplVar *vars, int nvar, char *out,
                        size_t cap) {
  if (!tpl || !out || cap == 0)
    return -1;

  size_t pos = 0;
  const char *p = tpl;

  while (p < tpl_end) {
    if (p[0] == '{' && p + 1 < tpl_end && p[1] == '{') {
      const char *start = p + 2;
      while (start < tpl_end && *start == ' ')
        start++;

      const char *end = find_close_braces(start, tpl_end);
      if (!end) {
        if (pos + 2 >= cap)
          return -1;
        out[pos++] = '{';
        out[pos++] = '{';
        p += 2;
        continue;
      }

      const char *kend = end;
      while (kend > start && kend[-1] == ' ')
        kend--;

      int klen = (int)(kend - start);

      if (klen > 0 && start[0] == '#') {
        start++;
        klen--;

        const char *tag;
        int taglen;
        int invert;

        if (klen > 3 && strncmp(start, "if ", 3) == 0) {
          tag = "if";
          taglen = 2;
          invert = 0;
          start += 3;
          klen -= 3;
          while (klen > 0 && *start == ' ') {
            start++;
            klen--;
          }
        } else if (klen > 7 && strncmp(start, "unless ", 7) == 0) {
          tag = "unless";
          taglen = 6;
          invert = 1;
          start += 7;
          klen -= 7;
          while (klen > 0 && *start == ' ') {
            start++;
            klen--;
          }
        } else {
          p = end + 2;
          continue;
        }

        const char *block_start = end + 2;
        const char *close = find_closing(block_start, tpl_end, tag, taglen);

        if (!close) {
          p = end + 2;
          continue;
        }

        const char *close_end = find_close_braces(close + 2, tpl_end);
        if (!close_end) {
          p = end + 2;
          continue;
        }
        close_end += 2;

        int truthy = tpl_truthy(vars, nvar, start, klen);
        int include_block = invert ? !truthy : truthy;

        if (include_block) {
          int inner_len = tpl_render_n(block_start, close, vars, nvar,
                                       out + pos, cap - pos);
          if (inner_len < 0)
            return -1;
          pos += (size_t)inner_len;
        }

        p = close_end;
        continue;
      } else if (klen > 0 && start[0] == '/') {
        p = end + 2;
        continue;
      } else if (klen > 0 && start[0] == '>') {
        p = end + 2;
        continue;
      } else {
        const char *val = tpl_lookup(vars, nvar, start, klen);
        const char *s = val ? val : "";
        size_t slen = strlen(s);
        if (pos + slen >= cap)
          return -1;
        memcpy(out + pos, s, slen);
        pos += slen;
        p = end + 2;
        continue;
      }
    }

    if (pos + 1 >= cap)
      return -1;
    out[pos++] = *p++;
  }

  out[pos] = '\0';
  return (int)pos;
}

int forgo_tpl_render(const char *tpl, const ForgoTplVar *vars, int nvar,
                     char *out, size_t cap) {
  int n =
      tpl_render_n(tpl, tpl ? tpl + strlen(tpl) : NULL, vars, nvar, out, cap);
  /* Half a page isn't one, and what is behind it in memory is nobody's */
  if (n < 0 && out && cap > 0)
    out[0] = '\0';
  return n;
}

char *forgo_tpl_render_new(const char *tpl, const ForgoTplVar *vars, int nvar) {
  if (!tpl)
    return NULL;
  size_t cap = strlen(tpl) + 1;
  for (int i = 0; i < nvar; i++)
    cap += vars[i].val ? strlen(vars[i].val) : 0;
  /* Enough unless a value is there several times */
  for (int tries = 0; tries < 6; tries++, cap *= 2) {
    char *out = malloc(cap);
    if (!out)
      return NULL;
    if (forgo_tpl_render(tpl, vars, nvar, out, cap) >= 0)
      return out;
    free(out);
  }
  return NULL;
}
