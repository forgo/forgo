#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_INCLUDE_DEPTH 4

static const char *content_type_for(const char *filename) {
  const char *dot = strrchr(filename, '.');
  if (!dot)
    return "application/octet-stream";
  if (strcmp(dot, ".html") == 0)
    return "text/html; charset=utf-8";
  if (strcmp(dot, ".css") == 0)
    return "text/css; charset=utf-8";
  if (strcmp(dot, ".js") == 0)
    return "application/javascript; charset=utf-8";
  if (strcmp(dot, ".ico") == 0)
    return "image/x-icon";
  return "application/octet-stream";
}

/* Sanitize a string into a C identifier fragment (non-alnum -> '_'). */
static void make_symbol(const char *s, char *out, size_t out_sz) {
  size_t i = 0;
  for (; s[i] && i < out_sz - 1; i++) {
    char c = s[i];
    out[i] = ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9'))
                 ? c
                 : '_';
  }
  out[i] = '\0';
}

/* Basename symbol (default): keeps short, stable names that main.c can
   reference directly (e.g. asset_authorize_html). */
static void basename_symbol(const char *filepath, char *out, size_t out_sz) {
  const char *base = strrchr(filepath, '/');
  base = base ? base + 1 : filepath;
  make_symbol(base, out, out_sz);
}

/* Read entire file into a malloc'd buffer. Sets *out_len. Returns NULL on
   error. */
static char *read_file(const char *path, long *out_len) {
  FILE *f = fopen(path, "rb");
  if (!f)
    return NULL;
  fseek(f, 0, SEEK_END);
  long len = ftell(f);
  rewind(f);
  char *buf = malloc((size_t)len + 1);
  if (!buf) {
    fclose(f);
    return NULL;
  }
  if ((long)fread(buf, 1, (size_t)len, f) != len) {
    fclose(f);
    free(buf);
    return NULL;
  }
  fclose(f);
  buf[len] = '\0';
  *out_len = len;
  return buf;
}

/* Get directory part of a filepath. Writes to out (including trailing /). */
static void dir_of(const char *filepath, char *out, size_t cap) {
  const char *last_slash = strrchr(filepath, '/');
  if (!last_slash) {
    out[0] = '\0';
    return;
  }
  size_t dlen = (size_t)(last_slash - filepath) + 1;
  if (dlen >= cap)
    dlen = cap - 1;
  memcpy(out, filepath, dlen);
  out[dlen] = '\0';
}

/* Resolve {{> path}} partial includes in buf. Returns a new malloc'd buffer
   with all includes resolved (up to max_depth levels). Caller must free. */
static char *resolve_includes(const char *buf, long len, const char *base_dir,
                              int depth) {
  if (depth > MAX_INCLUDE_DEPTH) {
    char *copy = malloc((size_t)len + 1);
    if (!copy)
      return NULL;
    memcpy(copy, buf, (size_t)len);
    copy[len] = '\0';
    return copy;
  }

  /* Count how large the result might be — start with generous estimate */
  size_t cap = (size_t)len * 2 + 4096;
  char *result = malloc(cap);
  if (!result)
    return NULL;
  size_t pos = 0;

  const char *p = buf;
  const char *end = buf + len;

  while (p < end) {
    /* Look for {{> */
    if (p + 4 < end && p[0] == '{' && p[1] == '{' && p[2] == '>') {
      const char *path_start = p + 3;
      while (path_start < end && *path_start == ' ')
        path_start++;

      const char *close = strstr(path_start, "}}");
      if (!close || close > end) {
        /* Not a valid include — copy literally */
        if (pos + 1 >= cap) {
          cap *= 2;
          result = realloc(result, cap);
        }
        result[pos++] = *p++;
        continue;
      }

      /* Extract path (trim trailing spaces) */
      const char *path_end = close;
      while (path_end > path_start && path_end[-1] == ' ')
        path_end--;

      size_t plen = (size_t)(path_end - path_start);
      char inc_path[1024];
      snprintf(inc_path, sizeof(inc_path), "%s%.*s", base_dir, (int)plen,
               path_start);

      /* Read the included file */
      long inc_len = 0;
      char *inc_buf = read_file(inc_path, &inc_len);
      if (!inc_buf) {
        fprintf(stderr, "embed: warning: cannot include '%s'\n", inc_path);
        p = close + 2;
        continue;
      }

      /* Resolve includes within the included file */
      char inc_dir[1024];
      dir_of(inc_path, inc_dir, sizeof(inc_dir));
      char *resolved = resolve_includes(inc_buf, inc_len, inc_dir, depth + 1);
      free(inc_buf);

      if (resolved) {
        size_t rlen = strlen(resolved);
        while (pos + rlen + 1 >= cap) {
          cap *= 2;
          result = realloc(result, cap);
        }
        memcpy(result + pos, resolved, rlen);
        pos += rlen;
        free(resolved);
      }

      p = close + 2;
      continue;
    }

    if (pos + 1 >= cap) {
      cap *= 2;
      result = realloc(result, cap);
    }
    result[pos++] = *p++;
  }

  result[pos] = '\0';
  return result;
}

/* A file with its includes. NULL if it can't be read. */
static char *load_asset(const char *filepath) {
  long len = 0;
  char *raw = read_file(filepath, &len);
  if (!raw) {
    fprintf(stderr, "embed: cannot open '%s': ", filepath);
    perror(NULL);
    return NULL;
  }
  char base_dir[1024];
  dir_of(filepath, base_dir, sizeof(base_dir));
  char *buf = resolve_includes(raw, len, base_dir, 0);
  free(raw);
  if (!buf)
    fprintf(stderr, "embed: out of memory resolving includes in '%s'\n",
            filepath);
  return buf;
}

/* Write a file as an array, with the version in the address of each file it
   asks for: /static/x.js becomes /static/~VERSION/x.js. */
static void emit_asset(const char *buf, const char *sym, const char *version) {
  static const char PREFIX[] = "/static/";
  char with[64];
  snprintf(with, sizeof(with), "/static/~%s/", version);
  size_t len = 0;
  printf("static const unsigned char asset_%s[] = {", sym);
  for (const char *p = buf; *p;) {
    int asks = strncmp(p, PREFIX, sizeof(PREFIX) - 1) == 0;
    const char *out = asks ? with : p;
    size_t n = asks ? strlen(with) : 1;
    for (size_t k = 0; k < n; k++) {
      if (len++ % 12 == 0)
        printf("\n    ");
      printf("0x%02x,", (unsigned char)out[k]);
    }
    p += asks ? sizeof(PREFIX) - 1 : 1;
  }
  printf("\n    0x00\n};\n");
  printf("static const size_t asset_%s_len = %zu;\n\n", sym, len);
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: embed file:url_path [file:url_path ...]\n");
    return 1;
  }

  int count = argc - 1;
  char **filepaths = malloc(sizeof(char *) * (size_t)count);
  char **url_paths = malloc(sizeof(char *) * (size_t)count);
  char **symbols = malloc(sizeof(char *) * (size_t)count);

  for (int i = 0; i < count; i++) {
    char *arg = argv[i + 1];
    char *colon = strchr(arg, ':');
    if (!colon) {
      fprintf(stderr, "embed: bad argument '%s' (expected file:url_path)\n",
              arg);
      return 1;
    }
    *colon = '\0';
    filepaths[i] = arg;
    url_paths[i] = colon + 1;
    symbols[i] = malloc(256);
    basename_symbol(filepaths[i], symbols[i], 256);
  }

  /* Disambiguate basename collisions (e.g. a shared/ re-export shim and the
     vendored original both named escape.js) by switching the colliding
     entries to their unique URL-derived symbol. Non-colliding basenames are
     left untouched so main.c's direct asset_<name> references keep working. */
  for (int i = 0; i < count; i++) {
    int collides = 0;
    for (int j = 0; j < count; j++) {
      if (j != i && strcmp(symbols[i], symbols[j]) == 0) {
        collides = 1;
        break;
      }
    }
    if (collides)
      make_symbol(url_paths[i], symbols[i], 256);
  }

  printf("/* Auto-generated by embed tool — do not edit */\n\n");
  printf("#include <stddef.h>\n\n");

  /* The version is a hash of all files (FNV-1a), so any change makes a new one */
  char **texts = malloc(sizeof(char *) * (size_t)count);
  unsigned long long hash = 14695981039346656037ULL;
  for (int i = 0; i < count; i++) {
    texts[i] = load_asset(filepaths[i]);
    if (!texts[i])
      return 1;
    for (const char *p = texts[i]; *p; p++)
      hash = (hash ^ (unsigned char)*p) * 1099511628211ULL;
    hash *= 1099511628211ULL;
  }
  char version[17];
  snprintf(version, sizeof(version), "%016llx", hash);
  printf("#define WEB_VERSION \"%s\"\n\n", version);

  for (int i = 0; i < count; i++) {
    emit_asset(texts[i], symbols[i], version);
    free(texts[i]);
  }
  free(texts);

  printf("typedef struct {\n");
  printf("    const char *path;\n");
  printf("    const char *content_type;\n");
  printf("    const unsigned char *data;\n");
  printf("    size_t len;\n");
  printf("} WebAsset;\n\n");

  printf("static const WebAsset web_assets[] = {\n");
  for (int i = 0; i < count; i++) {
    printf("    { \"%s\", \"%s\", asset_%s, asset_%s_len },\n", url_paths[i],
           content_type_for(filepaths[i]), symbols[i], symbols[i]);
  }
  printf("};\n\n");

  printf("#define WEB_ASSET_COUNT %d\n", count);

  for (int i = 0; i < count; i++)
    free(symbols[i]);
  free(filepaths);
  free(url_paths);
  free(symbols);

  return 0;
}
