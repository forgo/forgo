/*
    forgo_http.h
    ------------
    Lightweight C web framework: routing, middleware, context, response helpers.

    Slots into an existing accept loop -- does NOT own HTTP parsing, TLS,
    or the event loop.  Replaces only the dispatch + response layer.
*/

#ifndef FORGO_HTTP_H
#define FORGO_HTTP_H

#include <stddef.h>

/* -- Constants ------------------------------------------------------------ */

#define FORGO_HTTP_MAX_ROUTES 128
#define FORGO_HTTP_MAX_PARAMS 8
#define FORGO_HTTP_MAX_MIDDLEWARE 8
#define FORGO_HTTP_MAX_PARAM_NAME 32
#define FORGO_HTTP_MAX_PARAM_VAL 128
#define FORGO_HTTP_MAX_PATTERN 256
#define FORGO_HTTP_MAX_QUERY_ARENA 4096
#define FORGO_HTTP_MAX_BODY_ARENA 8192
#define FORGO_HTTP_MAX_HEADERS 2048

/* HTTP method bitmask -- allows PUT|PATCH on one route entry */
#define FORGO_HTTP_GET 0x01
#define FORGO_HTTP_POST 0x02
#define FORGO_HTTP_PUT 0x04
#define FORGO_HTTP_PATCH 0x08
#define FORGO_HTTP_DELETE 0x10
#define FORGO_HTTP_OPTIONS 0x20
#define FORGO_HTTP_ANY 0x3F

/* -- Core types ----------------------------------------------------------- */

typedef struct ForgoHttpCtx ForgoHttpCtx;
typedef void (*ForgoHttpHandler)(ForgoHttpCtx *ctx);
typedef void (*ForgoHttpMiddleware)(ForgoHttpCtx *ctx, ForgoHttpHandler next);

typedef struct {
  char name[FORGO_HTTP_MAX_PARAM_NAME];
  char value[FORGO_HTTP_MAX_PARAM_VAL];
} ForgoHttpParam;

struct ForgoHttpCtx {
  /* Request (pointers into caller's buffers -- no copies) */
  int fd;
  /* Takes what the response helpers write, if set. Otherwise it goes to fd. */
  void (*write)(void *to, const void *data, size_t len);
  void *write_to;
  const char *method;
  const char *path;
  const char *query;
  const char *body;
  int content_length;
  const char *auth_header;
  const char *cookie_header;
  const char *client_ip;
  const char *user_agent;
  const char *if_none_match; /* NULL if there is none */

  /* Path params (populated by router on match) */
  ForgoHttpParam params[FORGO_HTTP_MAX_PARAMS];
  int param_count;

  /* Query arena (bump allocator for decoded query values) */
  char query_arena[FORGO_HTTP_MAX_QUERY_ARENA];
  int query_arena_used;

  /* Body arena (bump allocator for decoded form values) */
  char body_arena[FORGO_HTTP_MAX_BODY_ARENA];
  int body_arena_used;

  /* User data (set by middleware, read by handlers) */
  void *user_data;

  /* Flags */
  int keep_open; /* SSE: set to 1 to prevent fd close */
  int responded; /* set to 1 after any response helper writes */

  /* Internal: middleware chain state */
  ForgoHttpMiddleware _mw_chain[FORGO_HTTP_MAX_MIDDLEWARE];
  ForgoHttpHandler _handler;
  int _mw_total;
  int _mw_index;
  const char *_default_headers; /* set by dispatch from router */
};

/* -- Route (internal storage) --------------------------------------------- */

typedef struct {
  int methods; /* bitmask */
  char pattern[FORGO_HTTP_MAX_PATTERN];
  ForgoHttpHandler handler;
  ForgoHttpMiddleware middleware[FORGO_HTTP_MAX_MIDDLEWARE];
  int middleware_count;
  /* Pre-parsed at registration: */
  int seg_count;
  int param_indices[FORGO_HTTP_MAX_PARAMS]; /* which segs are :params */
  char param_names[FORGO_HTTP_MAX_PARAMS][FORGO_HTTP_MAX_PARAM_NAME];
  int param_count;
} ForgoHttpRoute;

typedef struct {
  ForgoHttpRoute routes[FORGO_HTTP_MAX_ROUTES];
  int route_count;
  char default_headers[FORGO_HTTP_MAX_HEADERS];
  ForgoHttpHandler not_found; /* optional custom 404 */
} ForgoHttpRouter;

/* -- Router setup (called once at startup) -------------------------------- */

void forgo_http_router_init(ForgoHttpRouter *r);
void forgo_http_router_set_headers(ForgoHttpRouter *r, const char *headers);
void forgo_http_router_not_found(ForgoHttpRouter *r, ForgoHttpHandler handler);

/* Register a route. First-match-wins order. Returns 0 on success, -1 on error. */
int forgo_http_route(ForgoHttpRouter *r, int methods, const char *pattern,
                     ForgoHttpHandler handler);

/* Register with per-route middleware chain. mw array is copied into the route. */
int forgo_http_route_mw(ForgoHttpRouter *r, int methods, const char *pattern,
                        ForgoHttpMiddleware *mw, int mw_count,
                        ForgoHttpHandler handler);

/* Group helper: registers route at prefix+suffix with shared middleware. */
int forgo_http_group_route(ForgoHttpRouter *r, const char *prefix,
                           ForgoHttpMiddleware *mw, int mw_count, int methods,
                           const char *suffix, ForgoHttpHandler handler);

/* -- Dispatch (called per request) ---------------------------------------- */

/* Match route, run middleware chain, call handler.
   Returns ctx->keep_open (0=close fd, 1=SSE). */
int forgo_http_dispatch(ForgoHttpRouter *r, ForgoHttpCtx *ctx);

/* -- Context accessors (called by handlers) ------------------------------- */

const char *forgo_http_param(ForgoHttpCtx *ctx, const char *name);
const char *forgo_http_query(ForgoHttpCtx *ctx, const char *name);
int forgo_http_query_int(ForgoHttpCtx *ctx, const char *name, int def);
const char *forgo_http_body(ForgoHttpCtx *ctx, const char *name);
int forgo_http_body_int(ForgoHttpCtx *ctx, const char *name, int def);
int forgo_http_cookie(ForgoHttpCtx *ctx, const char *name, char *out,
                      size_t cap);

/* -- Response helpers (write to ctx->fd) ---------------------------------- */

void forgo_http_json(ForgoHttpCtx *ctx, int status, const char *json);
void forgo_http_error(ForgoHttpCtx *ctx, int status, const char *code);
void forgo_http_html(ForgoHttpCtx *ctx, int status, const char *html);
void forgo_http_redirect(ForgoHttpCtx *ctx, const char *location);
/* With more header lines, such as "Set-Cookie: ...\r\n". */
void forgo_http_redirect_extra(ForgoHttpCtx *ctx, const char *location,
                               const char *extra_headers);
void forgo_http_respond(ForgoHttpCtx *ctx, int status, const char *content_type,
                        const char *body);
void forgo_http_respond_extra(ForgoHttpCtx *ctx, int status,
                              const char *content_type,
                              const char *extra_headers, const char *body);
void forgo_http_respond_raw(ForgoHttpCtx *ctx, int status,
                            const char *content_type, const void *body,
                            size_t body_len);
int forgo_http_sse_begin(ForgoHttpCtx *ctx);

#endif /* FORGO_HTTP_H */
