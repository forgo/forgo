/*
    forgo_http.c
    ------------
    Lightweight C web framework: routing, middleware, context, response helpers.
*/

#define _GNU_SOURCE /* asprintf */

#include "forgo_http.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ========================================================================= */
/*  Internal helpers                                                          */
/* ========================================================================= */

/* URL-decode src into dst (in-place-safe). Handles %XX and +. */
static void fh_url_decode(const char *src, char *dst, size_t dst_cap) {
  size_t j = 0;
  for (size_t i = 0; src[i] && j < dst_cap - 1; i++) {
    if (src[i] == '%' && src[i + 1] && src[i + 2]) {
      char hex[3] = {src[i + 1], src[i + 2], '\0'};
      dst[j++] = (char)strtol(hex, NULL, 16);
      i += 2;
    } else if (src[i] == '+') {
      dst[j++] = ' ';
    } else {
      dst[j++] = src[i];
    }
  }
  dst[j] = '\0';
}

/* Map HTTP status code to reason phrase. */
static const char *fh_status_text(int status) {
  switch (status) {
  case 200:
    return "OK";
  case 201:
    return "Created";
  case 204:
    return "No Content";
  case 304:
    return "Not Modified";
  case 302:
    return "Found";
  case 400:
    return "Bad Request";
  case 401:
    return "Unauthorized";
  case 403:
    return "Forbidden";
  case 404:
    return "Not Found";
  case 405:
    return "Method Not Allowed";
  case 409:
    return "Conflict";
  case 413:
    return "Content Too Large";
  case 429:
    return "Too Many Requests";
  case 431:
    return "Request Header Fields Too Large";
  case 500:
    return "Internal Server Error";
  case 501:
    return "Not Implemented";
  case 503:
    return "Service Unavailable";
  default:
    return "Internal Server Error";
  }
}

/* Map method string to bitmask. Returns 0 for unknown. */
static int fh_method_bit(const char *method) {
  if (!method)
    return 0;
  if (strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0)
    return FORGO_HTTP_GET;
  if (strcmp(method, "POST") == 0)
    return FORGO_HTTP_POST;
  if (strcmp(method, "PUT") == 0)
    return FORGO_HTTP_PUT;
  if (strcmp(method, "PATCH") == 0)
    return FORGO_HTTP_PATCH;
  if (strcmp(method, "DELETE") == 0)
    return FORGO_HTTP_DELETE;
  if (strcmp(method, "OPTIONS") == 0)
    return FORGO_HTTP_OPTIONS;
  return 0;
}

/*
   Split path into segments by '/'.  Returns segment count.
   segs[i] points into a mutable copy of the path (caller provides buf).
   Leading empty segment from initial '/' is skipped.
*/
static int fh_split_path(const char *path, char *buf, size_t buf_cap,
                         char **segs, int max_segs) {
  if (!path || !*path)
    return 0;
  size_t len = strlen(path);
  if (len >= buf_cap)
    len = buf_cap - 1;
  memcpy(buf, path, len);
  buf[len] = '\0';

  /* Strip trailing slash (but keep root "/" as zero segments) */
  if (len > 1 && buf[len - 1] == '/')
    buf[len - 1] = '\0';

  int count = 0;
  char *p = buf;
  if (*p == '/')
    p++; /* skip leading slash */

  while (*p && count < max_segs) {
    segs[count++] = p;
    char *slash = strchr(p, '/');
    if (slash) {
      *slash = '\0';
      p = slash + 1;
    } else {
      break;
    }
  }
  return count;
}

/* Parse a pattern into a route's pre-computed segment data. */
static void fh_parse_pattern(ForgoHttpRoute *route) {
  char buf[FORGO_HTTP_MAX_PATTERN];
  char *segs[FORGO_HTTP_MAX_PARAMS * 4]; /* generous upper bound */
  int max_segs = (int)(sizeof(segs) / sizeof(segs[0]));

  route->seg_count =
      fh_split_path(route->pattern, buf, sizeof(buf), segs, max_segs);
  route->param_count = 0;

  for (int i = 0;
       i < route->seg_count && route->param_count < FORGO_HTTP_MAX_PARAMS;
       i++) {
    if (segs[i][0] == ':') {
      route->param_indices[route->param_count] = i;
      size_t nlen = strlen(segs[i] + 1);
      if (nlen >= FORGO_HTTP_MAX_PARAM_NAME)
        nlen = FORGO_HTTP_MAX_PARAM_NAME - 1;
      memcpy(route->param_names[route->param_count], segs[i] + 1, nlen);
      route->param_names[route->param_count][nlen] = '\0';
      route->param_count++;
    }
  }
}

/* ========================================================================= */
/*  Router setup                                                              */
/* ========================================================================= */

void forgo_http_router_init(ForgoHttpRouter *r) {
  memset(r, 0, sizeof(*r));
}

void forgo_http_router_set_headers(ForgoHttpRouter *r, const char *headers) {
  size_t len = strlen(headers);
  if (len >= FORGO_HTTP_MAX_HEADERS)
    len = FORGO_HTTP_MAX_HEADERS - 1;
  memcpy(r->default_headers, headers, len);
  r->default_headers[len] = '\0';
}

void forgo_http_router_not_found(ForgoHttpRouter *r, ForgoHttpHandler handler) {
  r->not_found = handler;
}

int forgo_http_route(ForgoHttpRouter *r, int methods, const char *pattern,
                     ForgoHttpHandler handler) {
  return forgo_http_route_mw(r, methods, pattern, NULL, 0, handler);
}

int forgo_http_route_mw(ForgoHttpRouter *r, int methods, const char *pattern,
                        ForgoHttpMiddleware *mw, int mw_count,
                        ForgoHttpHandler handler) {
  if (r->route_count >= FORGO_HTTP_MAX_ROUTES)
    return -1;
  if (!pattern || !handler)
    return -1;
  if (mw_count > FORGO_HTTP_MAX_MIDDLEWARE)
    return -1;

  ForgoHttpRoute *route = &r->routes[r->route_count];
  memset(route, 0, sizeof(*route));

  route->methods = methods;
  route->handler = handler;

  size_t plen = strlen(pattern);
  if (plen >= FORGO_HTTP_MAX_PATTERN)
    plen = FORGO_HTTP_MAX_PATTERN - 1;
  memcpy(route->pattern, pattern, plen);
  route->pattern[plen] = '\0';

  if (mw && mw_count > 0) {
    memcpy(route->middleware, mw,
           (size_t)mw_count * sizeof(ForgoHttpMiddleware));
    route->middleware_count = mw_count;
  }

  fh_parse_pattern(route);
  r->route_count++;
  return 0;
}

int forgo_http_group_route(ForgoHttpRouter *r, const char *prefix,
                           ForgoHttpMiddleware *mw, int mw_count, int methods,
                           const char *suffix, ForgoHttpHandler handler) {
  char full[FORGO_HTTP_MAX_PATTERN];
  int n = snprintf(full, sizeof(full), "%s%s", prefix ? prefix : "",
                   suffix ? suffix : "");
  if (n < 0 || (size_t)n >= sizeof(full))
    return -1;
  return forgo_http_route_mw(r, methods, full, mw, mw_count, handler);
}

/* ========================================================================= */
/*  Middleware chain                                                           */
/* ========================================================================= */

static void fh_chain_next(ForgoHttpCtx *ctx) {
  if (ctx->_mw_index < ctx->_mw_total) {
    ForgoHttpMiddleware mw = ctx->_mw_chain[ctx->_mw_index++];
    mw(ctx, fh_chain_next);
  } else {
    ctx->_handler(ctx);
  }
}

/* ========================================================================= */
/*  Dispatch                                                                  */
/* ========================================================================= */

static int fh_dispatch(ForgoHttpRouter *r, ForgoHttpCtx *ctx) {
  if (!r || !ctx)
    return 0;

  /* Make router's default headers available to response helpers */
  ctx->_default_headers = r->default_headers[0] ? r->default_headers : NULL;

  /* Normalize: strip trailing slash (but not root "/") */
  char norm_path[FORGO_HTTP_MAX_PATTERN];
  size_t plen = ctx->path ? strlen(ctx->path) : 0;
  if (plen >= sizeof(norm_path))
    plen = sizeof(norm_path) - 1;
  if (plen > 0) {
    memcpy(norm_path, ctx->path, plen);
    norm_path[plen] = '\0';
    if (plen > 1 && norm_path[plen - 1] == '/')
      norm_path[--plen] = '\0';
  } else {
    norm_path[0] = '/';
    norm_path[1] = '\0';
  }
  /* Whoever dispatches doesn't use it after that */
  /* cppcheck-suppress autoVariables */
  ctx->path = norm_path;

  /* Split request path */
  char req_buf[FORGO_HTTP_MAX_PATTERN];
  char *req_segs[FORGO_HTTP_MAX_PARAMS * 4];
  int req_seg_count =
      fh_split_path(norm_path, req_buf, sizeof(req_buf), req_segs,
                    (int)(sizeof(req_segs) / sizeof(req_segs[0])));

  int method_bit = fh_method_bit(ctx->method);
  int path_matched = 0; /* track if any route matched the path */

  for (int i = 0; i < r->route_count; i++) {
    ForgoHttpRoute *route = &r->routes[i];

    /* Segment count must match */
    if (route->seg_count != req_seg_count)
      continue;

    /* Split pattern for comparison */
    char pat_buf[FORGO_HTTP_MAX_PATTERN];
    char *pat_segs[FORGO_HTTP_MAX_PARAMS * 4];
    int pat_seg_count =
        fh_split_path(route->pattern, pat_buf, sizeof(pat_buf), pat_segs,
                      (int)(sizeof(pat_segs) / sizeof(pat_segs[0])));
    if (pat_seg_count != req_seg_count)
      continue;

    /* Compare each segment */
    int match = 1;
    for (int s = 0; s < req_seg_count; s++) {
      if (pat_segs[s][0] == ':')
        continue; /* param -- matches anything */
      if (strcmp(pat_segs[s], req_segs[s]) != 0) {
        match = 0;
        break;
      }
    }
    if (!match)
      continue;

    path_matched = 1;

    /* Check method -- if wrong, keep looking for another route */
    if (!(route->methods & method_bit))
      continue;

    /* Extract path params */
    ctx->param_count = 0;
    for (int p = 0;
         p < route->param_count && ctx->param_count < FORGO_HTTP_MAX_PARAMS;
         p++) {
      int idx = route->param_indices[p];
      ForgoHttpParam *param = &ctx->params[ctx->param_count];
      size_t nlen = strlen(route->param_names[p]);
      if (nlen >= FORGO_HTTP_MAX_PARAM_NAME)
        nlen = FORGO_HTTP_MAX_PARAM_NAME - 1;
      memcpy(param->name, route->param_names[p], nlen);
      param->name[nlen] = '\0';

      size_t vlen = strlen(req_segs[idx]);
      if (vlen >= FORGO_HTTP_MAX_PARAM_VAL)
        vlen = FORGO_HTTP_MAX_PARAM_VAL - 1;
      memcpy(param->value, req_segs[idx], vlen);
      param->value[vlen] = '\0';

      ctx->param_count++;
    }

    /* Run middleware chain + handler */
    ctx->_handler = route->handler;
    ctx->_mw_total = route->middleware_count;
    ctx->_mw_index = 0;
    if (route->middleware_count > 0) {
      memcpy(ctx->_mw_chain, route->middleware,
             (size_t)route->middleware_count * sizeof(ForgoHttpMiddleware));
      fh_chain_next(ctx);
    } else {
      route->handler(ctx);
    }

    return ctx->keep_open;
  }

  /* Path matched but no method matched -- 405 */
  if (path_matched) {
    forgo_http_error(ctx, 405, "method_not_allowed");
    return ctx->keep_open;
  }

  /* No route matched */
  if (r->not_found) {
    r->not_found(ctx);
  } else {
    forgo_http_error(ctx, 404, "not_found");
  }
  return ctx->keep_open;
}

int forgo_http_dispatch(ForgoHttpRouter *r, ForgoHttpCtx *ctx) {
  /* Handlers see it without a slash at the end, in memory that is gone after */
  const char *path = ctx ? ctx->path : NULL;
  int found = fh_dispatch(r, ctx);
  if (ctx)
    ctx->path = path;
  return found;
}

/* ========================================================================= */
/*  Context accessors                                                         */
/* ========================================================================= */

const char *forgo_http_param(ForgoHttpCtx *ctx, const char *name) {
  if (!ctx || !name)
    return NULL;
  for (int i = 0; i < ctx->param_count; i++) {
    if (strcmp(ctx->params[i].name, name) == 0)
      return ctx->params[i].value;
  }
  return NULL;
}

const char *forgo_http_query(ForgoHttpCtx *ctx, const char *name) {
  if (!ctx || !name || !ctx->query || !*ctx->query)
    return NULL;

  size_t klen = strlen(name);
  const char *p = ctx->query;

  while (p) {
    if (strncmp(p, name, klen) == 0 && p[klen] == '=') {
      const char *start = p + klen + 1;
      const char *end = strchr(start, '&');
      size_t raw_len = end ? (size_t)(end - start) : strlen(start);

      /* Decode into arena */
      size_t avail =
          (size_t)(FORGO_HTTP_MAX_QUERY_ARENA - ctx->query_arena_used);
      if (avail < 2)
        return NULL; /* arena full */

      /* Copy raw value to temp buffer for decode */
      char raw[FORGO_HTTP_MAX_QUERY_ARENA];
      if (raw_len >= sizeof(raw))
        raw_len = sizeof(raw) - 1;
      memcpy(raw, start, raw_len);
      raw[raw_len] = '\0';

      char *dst = ctx->query_arena + ctx->query_arena_used;
      fh_url_decode(raw, dst, avail);
      size_t decoded_len = strlen(dst);
      ctx->query_arena_used += (int)decoded_len + 1;

      return dst;
    }
    p = strchr(p, '&');
    if (p)
      p++;
  }
  return NULL;
}

int forgo_http_query_int(ForgoHttpCtx *ctx, const char *name, int def) {
  const char *val = forgo_http_query(ctx, name);
  if (!val || !*val)
    return def;
  return atoi(val);
}

const char *forgo_http_body(ForgoHttpCtx *ctx, const char *name) {
  if (!ctx || !name || !ctx->body || !*ctx->body)
    return NULL;

  size_t klen = strlen(name);
  const char *p = ctx->body;

  while (p) {
    if (strncmp(p, name, klen) == 0 && p[klen] == '=') {
      const char *start = p + klen + 1;
      const char *end = strchr(start, '&');
      size_t raw_len = end ? (size_t)(end - start) : strlen(start);

      /* Decode into arena */
      size_t avail = (size_t)(FORGO_HTTP_MAX_BODY_ARENA - ctx->body_arena_used);
      if (avail < 2)
        return NULL; /* arena full */

      /* Copy raw value to temp buffer for decode */
      char raw[FORGO_HTTP_MAX_BODY_ARENA];
      if (raw_len >= sizeof(raw))
        raw_len = sizeof(raw) - 1;
      memcpy(raw, start, raw_len);
      raw[raw_len] = '\0';

      char *dst = ctx->body_arena + ctx->body_arena_used;
      fh_url_decode(raw, dst, avail);
      size_t decoded_len = strlen(dst);
      ctx->body_arena_used += (int)decoded_len + 1;

      return dst;
    }
    p = strchr(p, '&');
    if (p)
      p++;
  }
  return NULL;
}

int forgo_http_body_int(ForgoHttpCtx *ctx, const char *name, int def) {
  const char *val = forgo_http_body(ctx, name);
  if (!val || !*val)
    return def;
  return atoi(val);
}

int forgo_http_cookie(ForgoHttpCtx *ctx, const char *name, char *out,
                      size_t cap) {
  if (!ctx || !name || !out || cap == 0)
    return -1;
  const char *cookies = ctx->cookie_header;
  if (!cookies || !*cookies) {
    out[0] = '\0';
    return -1;
  }

  size_t nlen = strlen(name);
  const char *p = cookies;

  while (p) {
    while (*p == ' ' || *p == ';')
      p++;
    if (!*p)
      break;
    if (strncmp(p, name, nlen) == 0 && p[nlen] == '=') {
      const char *val = p + nlen + 1;
      const char *end = strchr(val, ';');
      size_t vlen = end ? (size_t)(end - val) : strlen(val);
      if (vlen >= cap)
        vlen = cap - 1;
      memcpy(out, val, vlen);
      out[vlen] = '\0';
      return 0;
    }
    p = strchr(p, ';');
    if (p)
      p++;
  }
  out[0] = '\0';
  return -1;
}

/* ========================================================================= */
/*  Response helpers                                                          */
/* ========================================================================= */

void forgo_http_respond(ForgoHttpCtx *ctx, int status, const char *content_type,
                        const char *body) {
  forgo_http_respond_extra(ctx, status, content_type, NULL, body);
}

static void fh_write(ForgoHttpCtx *ctx, const void *data, size_t len) {
  if (ctx->write) {
    ctx->write(ctx->write_to, data, len);
    return;
  }
  for (const char *p = data; len > 0;) {
    ssize_t n = write(ctx->fd, p, len);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return; /* the client is gone */
    p += n;
    len -= (size_t)n;
  }
}

/* A whole response. extra is header lines, each with its line end, or NULL. */
static void fh_send(ForgoHttpCtx *ctx, int status, const char *headers,
                    const char *extra, const char *content_type,
                    const void *body, size_t body_len) {
  char *head;
  int len = asprintf(&head,
                     "HTTP/1.1 %d %s\r\n%s%s%s%s%s"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n"
                     "\r\n",
                     status, fh_status_text(status), headers ? headers : "",
                     extra ? extra : "", content_type ? "Content-Type: " : "",
                     content_type ? content_type : "",
                     content_type ? "\r\n" : "", body_len);
  if (len < 0)
    return;
  fh_write(ctx, head, (size_t)len);
  free(head);
  if (body_len > 0 && !(ctx->method && strcmp(ctx->method, "HEAD") == 0))
    fh_write(ctx, body, body_len);
}

void forgo_http_respond_extra(ForgoHttpCtx *ctx, int status,
                              const char *content_type,
                              const char *extra_headers, const char *body) {
  if (!ctx)
    return;
  ctx->responded = 1;
  fh_send(ctx, status, ctx->_default_headers, extra_headers, content_type, body,
          body ? strlen(body) : 0);
}

void forgo_http_respond_raw(ForgoHttpCtx *ctx, int status,
                            const char *content_type, const void *body,
                            size_t body_len) {
  if (!ctx)
    return;
  ctx->responded = 1;
  fh_send(ctx, status, ctx->_default_headers, NULL, content_type, body,
          body ? body_len : 0);
}

void forgo_http_json(ForgoHttpCtx *ctx, int status, const char *json) {
  forgo_http_respond(ctx, status, "application/json", json);
}

void forgo_http_error(ForgoHttpCtx *ctx, int status, const char *code) {
  char body[256];
  snprintf(body, sizeof(body), "{\"error\":\"%s\"}", code ? code : "error");
  forgo_http_json(ctx, status, body);
}

void forgo_http_html(ForgoHttpCtx *ctx, int status, const char *html) {
  forgo_http_respond(ctx, status, "text/html; charset=utf-8", html);
}

void forgo_http_redirect(ForgoHttpCtx *ctx, const char *location) {
  forgo_http_redirect_extra(ctx, location, NULL);
}

void forgo_http_redirect_extra(ForgoHttpCtx *ctx, const char *location,
                               const char *extra_headers) {
  if (!ctx || !location)
    return;
  ctx->responded = 1;

  if (!extra_headers)
    extra_headers = "";
  size_t cap = strlen(location) + strlen(extra_headers) + 16;
  char *extra = malloc(cap);
  if (!extra)
    return;
  size_t n = (size_t)snprintf(extra, cap, "%sLocation: ", extra_headers);
  /* Without control characters, which could begin another header */
  for (const char *p = location; *p; p++)
    if ((unsigned char)*p >= 0x20 && *p != 0x7f)
      extra[n++] = *p;
  memcpy(extra + n, "\r\n", 3);
  fh_send(ctx, 302, ctx->_default_headers, extra, NULL, NULL, 0);
  free(extra);
}

int forgo_http_sse_begin(ForgoHttpCtx *ctx) {
  if (!ctx)
    return -1;
  ctx->keep_open = 1;
  ctx->responded = 1;

  const char *header = "HTTP/1.1 200 OK\r\n"
                       "Content-Type: text/event-stream\r\n"
                       "Cache-Control: no-cache\r\n"
                       "X-Accel-Buffering: no\r\n" /* nginx: as they come */
                       "Connection: keep-alive\r\n"
                       "\r\n";
  fh_write(ctx, header, strlen(header));
  return 0;
}
