/*
    test_forgo_http.c
    -----------------
    Unit tests for the forgo_http lightweight web framework library.
*/

#include "test_framework.h"
#include "forgo_http.h"

/* ========================================================================= */
/*  Helpers                                                                   */
/* ========================================================================= */

/* Read all available data from an fd into buf. Returns bytes read. */
static int read_all(int fd, char *buf, size_t cap) {
  int total = 0;
  while ((size_t)total < cap - 1) {
    int n = (int)read(fd, buf + total, cap - 1 - (size_t)total);
    if (n <= 0) break;
    total += n;
  }
  buf[total] = '\0';
  return total;
}

/* Create a pipe and return the write end; *read_fd receives the read end. */
static int make_pipe(int *read_fd) {
  int fds[2];
  if (pipe(fds) != 0) return -1;
  *read_fd = fds[0];
  return fds[1]; /* write end */
}

/* Stub handlers for testing */
static void handler_ok(ForgoHttpCtx *ctx) {
  forgo_http_json(ctx, 200, "{\"ok\":true}");
}

static void handler_with_param(ForgoHttpCtx *ctx) {
  const char *id = forgo_http_param(ctx, "id");
  char json[128];
  snprintf(json, sizeof(json), "{\"id\":\"%s\"}", id ? id : "null");
  forgo_http_json(ctx, 200, json);
}

static void handler_two_params(ForgoHttpCtx *ctx) {
  const char *uid = forgo_http_param(ctx, "uid");
  const char *rid = forgo_http_param(ctx, "rid");
  char json[256];
  snprintf(json, sizeof(json), "{\"uid\":\"%s\",\"rid\":\"%s\"}",
           uid ? uid : "null", rid ? rid : "null");
  forgo_http_json(ctx, 200, json);
}

static void handler_not_found(ForgoHttpCtx *ctx) {
  forgo_http_error(ctx, 404, "custom_not_found");
}


/* ========================================================================= */
/*  Router registration tests                                                 */
/* ========================================================================= */

TEST(router_init) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  ASSERT_EQ(r.route_count, 0);
  ASSERT_NULL(r.not_found);
}

TEST(route_registration) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);

  ASSERT_EQ(forgo_http_route(&r, FORGO_HTTP_GET, "/health", handler_ok), 0);
  ASSERT_EQ(r.route_count, 1);

  ASSERT_EQ(forgo_http_route(&r, FORGO_HTTP_POST, "/users", handler_ok), 0);
  ASSERT_EQ(r.route_count, 2);
}

TEST(route_overflow) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);

  for (int i = 0; i < FORGO_HTTP_MAX_ROUTES; i++) {
    char pat[32];
    snprintf(pat, sizeof(pat), "/r%d", i);
    ASSERT_EQ(forgo_http_route(&r, FORGO_HTTP_GET, pat, handler_ok), 0);
  }
  /* One more should fail */
  ASSERT_EQ(forgo_http_route(&r, FORGO_HTTP_GET, "/overflow", handler_ok), -1);
}

TEST(route_null_handler) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  ASSERT_EQ(forgo_http_route(&r, FORGO_HTTP_GET, "/x", NULL), -1);
}

TEST(route_null_pattern) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  ASSERT_EQ(forgo_http_route(&r, FORGO_HTTP_GET, NULL, handler_ok), -1);
}

/* ========================================================================= */
/*  Pattern parsing tests                                                     */
/* ========================================================================= */

TEST(pattern_segments) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_GET, "/api/v1/users", handler_ok);

  ASSERT_EQ(r.routes[0].seg_count, 3);
  ASSERT_EQ(r.routes[0].param_count, 0);
}

TEST(pattern_with_param) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_GET, "/users/:id", handler_ok);

  ASSERT_EQ(r.routes[0].seg_count, 2);
  ASSERT_EQ(r.routes[0].param_count, 1);
  ASSERT_EQ(r.routes[0].param_indices[0], 1);
  ASSERT_STR_EQ(r.routes[0].param_names[0], "id");
}

TEST(pattern_multi_param) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_GET, "/users/:uid/roles/:rid", handler_ok);

  ASSERT_EQ(r.routes[0].seg_count, 4);
  ASSERT_EQ(r.routes[0].param_count, 2);
  ASSERT_EQ(r.routes[0].param_indices[0], 1);
  ASSERT_EQ(r.routes[0].param_indices[1], 3);
  ASSERT_STR_EQ(r.routes[0].param_names[0], "uid");
  ASSERT_STR_EQ(r.routes[0].param_names[1], "rid");
}

/* ========================================================================= */
/*  Path matching tests                                                       */
/* ========================================================================= */

TEST(match_exact) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_GET, "/api/v1/health", handler_ok);

  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/api/v1/health"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "200 OK") != NULL);
  ASSERT(strstr(buf, "{\"ok\":true}") != NULL);
}

TEST(match_parameterized) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_GET, "/users/:id", handler_with_param);

  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/users/abc123"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "200 OK") != NULL);
  ASSERT(strstr(buf, "\"id\":\"abc123\"") != NULL);
}

TEST(match_multi_param) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_GET, "/users/:uid/roles/:rid", handler_two_params);

  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/users/u1/roles/r2"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "\"uid\":\"u1\"") != NULL);
  ASSERT(strstr(buf, "\"rid\":\"r2\"") != NULL);
}

TEST(match_static_before_param) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  /* Register specific before parameterized */
  forgo_http_route(&r, FORGO_HTTP_GET, "/users/resolve", handler_ok);
  forgo_http_route(&r, FORGO_HTTP_GET, "/users/:id", handler_with_param);

  /* Should match /users/resolve as the first (static) route */
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/users/resolve"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "{\"ok\":true}") != NULL);
}

TEST(match_no_partial) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_GET, "/api/v1", handler_ok);

  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/api/v1/extra"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "404") != NULL);
}

TEST(match_trailing_slash) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_GET, "/health", handler_ok);

  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/health/"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "200 OK") != NULL);
}

TEST(match_root) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_GET, "/", handler_ok);

  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "200 OK") != NULL);
}

/* ========================================================================= */
/*  Method filtering tests                                                    */
/* ========================================================================= */

TEST(method_mismatch) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_GET, "/data", handler_ok);

  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "POST", .path = "/data"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "405") != NULL);
}

TEST(method_put_patch_combo) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_PUT | FORGO_HTTP_PATCH, "/item/:id", handler_with_param);

  /* PUT should work */
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "PUT", .path = "/item/42"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);
  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "200 OK") != NULL);

  /* PATCH should work */
  wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx2 = {.fd = wfd, .method = "PATCH", .path = "/item/42"};
  forgo_http_dispatch(&r, &ctx2);
  close(wfd);
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "200 OK") != NULL);

  /* DELETE should fail with 405 */
  wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx3 = {.fd = wfd, .method = "DELETE", .path = "/item/42"};
  forgo_http_dispatch(&r, &ctx3);
  close(wfd);
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "405") != NULL);
}

TEST(method_any) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_ANY, "/any", handler_ok);

  const char *methods[] = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"};
  for (int i = 0; i < 6; i++) {
    int rfd;
    int wfd = make_pipe(&rfd);
    ForgoHttpCtx ctx = {.fd = wfd, .method = methods[i], .path = "/any"};
    forgo_http_dispatch(&r, &ctx);
    close(wfd);
    char buf[4096];
    read_all(rfd, buf, sizeof(buf));
    close(rfd);
    ASSERT(strstr(buf, "200 OK") != NULL);
  }
}

/* ========================================================================= */
/*  Param extraction tests                                                    */
/* ========================================================================= */

TEST(param_by_name) {
  ForgoHttpCtx ctx = {0};
  ctx.param_count = 2;
  memcpy(ctx.params[0].name, "id", 3);
  memcpy(ctx.params[0].value, "abc", 4);
  memcpy(ctx.params[1].name, "name", 5);
  memcpy(ctx.params[1].value, "test", 5);

  ASSERT_STR_EQ(forgo_http_param(&ctx, "id"), "abc");
  ASSERT_STR_EQ(forgo_http_param(&ctx, "name"), "test");
}

TEST(param_missing) {
  ForgoHttpCtx ctx = {0};
  ctx.param_count = 1;
  memcpy(ctx.params[0].name, "id", 3);
  memcpy(ctx.params[0].value, "abc", 4);

  ASSERT_NULL(forgo_http_param(&ctx, "missing"));
}

/* ========================================================================= */
/*  Query extraction tests                                                    */
/* ========================================================================= */

TEST(query_basic) {
  ForgoHttpCtx ctx = {0};
  ctx.query = "name=alice&age=30";

  const char *name = forgo_http_query(&ctx, "name");
  ASSERT_NOT_NULL(name);
  ASSERT_STR_EQ(name, "alice");

  const char *age = forgo_http_query(&ctx, "age");
  ASSERT_NOT_NULL(age);
  ASSERT_STR_EQ(age, "30");
}

TEST(query_url_decode) {
  ForgoHttpCtx ctx = {0};
  ctx.query = "q=hello+world&path=%2Ffoo%2Fbar";

  const char *q = forgo_http_query(&ctx, "q");
  ASSERT_NOT_NULL(q);
  ASSERT_STR_EQ(q, "hello world");

  const char *path = forgo_http_query(&ctx, "path");
  ASSERT_NOT_NULL(path);
  ASSERT_STR_EQ(path, "/foo/bar");
}

TEST(query_missing) {
  ForgoHttpCtx ctx = {0};
  ctx.query = "a=1&b=2";
  ASSERT_NULL(forgo_http_query(&ctx, "c"));
}

TEST(query_empty) {
  ForgoHttpCtx ctx = {0};
  ctx.query = "";
  ASSERT_NULL(forgo_http_query(&ctx, "x"));
}

TEST(query_null) {
  ForgoHttpCtx ctx = {0};
  ctx.query = NULL;
  ASSERT_NULL(forgo_http_query(&ctx, "x"));
}

TEST(query_int_present) {
  ForgoHttpCtx ctx = {0};
  ctx.query = "offset=10&limit=50";

  ASSERT_EQ(forgo_http_query_int(&ctx, "offset", 0), 10);
  ASSERT_EQ(forgo_http_query_int(&ctx, "limit", 25), 50);
}

TEST(query_int_default) {
  ForgoHttpCtx ctx = {0};
  ctx.query = "offset=10";

  ASSERT_EQ(forgo_http_query_int(&ctx, "missing", 99), 99);
}

TEST(query_arena_overflow) {
  ForgoHttpCtx ctx = {0};
  /* Fill arena to near capacity */
  ctx.query_arena_used = FORGO_HTTP_MAX_QUERY_ARENA - 1;
  ctx.query = "x=value";
  ASSERT_NULL(forgo_http_query(&ctx, "x"));
}

/* ========================================================================= */
/*  Body extraction tests                                                     */
/* ========================================================================= */

TEST(body_basic) {
  ForgoHttpCtx ctx = {0};
  ctx.body = "username=alice&email=bob%40example.com";

  const char *username = forgo_http_body(&ctx, "username");
  ASSERT_NOT_NULL(username);
  ASSERT_STR_EQ(username, "alice");

  const char *email = forgo_http_body(&ctx, "email");
  ASSERT_NOT_NULL(email);
  ASSERT_STR_EQ(email, "bob@example.com");
}

TEST(body_url_decode) {
  ForgoHttpCtx ctx = {0};
  ctx.body = "name=hello+world&path=%2Ffoo%2Fbar";

  const char *name = forgo_http_body(&ctx, "name");
  ASSERT_NOT_NULL(name);
  ASSERT_STR_EQ(name, "hello world");

  const char *path = forgo_http_body(&ctx, "path");
  ASSERT_NOT_NULL(path);
  ASSERT_STR_EQ(path, "/foo/bar");
}

TEST(body_missing) {
  ForgoHttpCtx ctx = {0};
  ctx.body = "a=1&b=2";
  ASSERT_NULL(forgo_http_body(&ctx, "c"));
}

TEST(body_null) {
  ForgoHttpCtx ctx = {0};
  ctx.body = NULL;
  ASSERT_NULL(forgo_http_body(&ctx, "x"));
}

TEST(body_int) {
  ForgoHttpCtx ctx = {0};
  ctx.body = "count=42&flag=1";
  ASSERT_EQ(forgo_http_body_int(&ctx, "count", 0), 42);
  ASSERT_EQ(forgo_http_body_int(&ctx, "missing", 99), 99);
}

TEST(body_arena_overflow) {
  ForgoHttpCtx ctx = {0};
  ctx.body_arena_used = FORGO_HTTP_MAX_BODY_ARENA - 1;
  ctx.body = "x=value";
  ASSERT_NULL(forgo_http_body(&ctx, "x"));
}

/* ========================================================================= */
/*  Cookie extraction tests                                                   */
/* ========================================================================= */

TEST(cookie_middle) {
  ForgoHttpCtx ctx = {0};
  ctx.cookie_header = "a=1; session=abc123; b=2";

  char val[64];
  ASSERT_EQ(forgo_http_cookie(&ctx, "session", val, sizeof(val)), 0);
  ASSERT_STR_EQ(val, "abc123");
}

TEST(cookie_end) {
  ForgoHttpCtx ctx = {0};
  ctx.cookie_header = "a=1; token=xyz";

  char val[64];
  ASSERT_EQ(forgo_http_cookie(&ctx, "token", val, sizeof(val)), 0);
  ASSERT_STR_EQ(val, "xyz");
}

TEST(cookie_first) {
  ForgoHttpCtx ctx = {0};
  ctx.cookie_header = "first=hello; second=world";

  char val[64];
  ASSERT_EQ(forgo_http_cookie(&ctx, "first", val, sizeof(val)), 0);
  ASSERT_STR_EQ(val, "hello");
}

TEST(cookie_missing) {
  ForgoHttpCtx ctx = {0};
  ctx.cookie_header = "a=1; b=2";

  char val[64];
  ASSERT_EQ(forgo_http_cookie(&ctx, "missing", val, sizeof(val)), -1);
  ASSERT_STR_EQ(val, "");
}

TEST(cookie_null_header) {
  ForgoHttpCtx ctx = {0};
  ctx.cookie_header = NULL;

  char val[64];
  ASSERT_EQ(forgo_http_cookie(&ctx, "x", val, sizeof(val)), -1);
}

/* ========================================================================= */
/*  Middleware tests                                                          */
/* ========================================================================= */

static int mw_called = 0;

static void mw_passthrough(ForgoHttpCtx *ctx, ForgoHttpHandler next) {
  mw_called++;
  next(ctx);
}

TEST(middleware_passthrough) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  ForgoHttpMiddleware mw[] = {mw_passthrough};
  forgo_http_route_mw(&r, FORGO_HTTP_GET, "/mw", mw, 1, handler_ok);

  mw_called = 0;
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/mw"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT_EQ(mw_called, 1);
  ASSERT(strstr(buf, "200 OK") != NULL);
}

static void mw_short_circuit(ForgoHttpCtx *ctx, ForgoHttpHandler next) {
  (void)next;
  forgo_http_error(ctx, 401, "unauthorized");
}

TEST(middleware_short_circuit) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  ForgoHttpMiddleware mw[] = {mw_short_circuit};
  forgo_http_route_mw(&r, FORGO_HTTP_GET, "/protected", mw, 1, handler_ok);

  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/protected"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "401") != NULL);
  ASSERT(strstr(buf, "unauthorized") != NULL);
}

static int mw_order_log[4];
static int mw_order_idx = 0;

static void mw_order_first(ForgoHttpCtx *ctx, ForgoHttpHandler next) {
  mw_order_log[mw_order_idx++] = 1;
  next(ctx);
}

static void mw_order_second(ForgoHttpCtx *ctx, ForgoHttpHandler next) {
  mw_order_log[mw_order_idx++] = 2;
  next(ctx);
}

TEST(middleware_ordering) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  ForgoHttpMiddleware mw[] = {mw_order_first, mw_order_second};
  forgo_http_route_mw(&r, FORGO_HTTP_GET, "/order", mw, 2, handler_ok);

  mw_order_idx = 0;
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/order"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);
  close(rfd);

  ASSERT_EQ(mw_order_idx, 2);
  ASSERT_EQ(mw_order_log[0], 1);
  ASSERT_EQ(mw_order_log[1], 2);
}

static void mw_set_user_data(ForgoHttpCtx *ctx, ForgoHttpHandler next) {
  ctx->user_data = (void *)"admin_user";
  next(ctx);
}

static void handler_check_user_data(ForgoHttpCtx *ctx) {
  const char *user = (const char *)ctx->user_data;
  char json[128];
  snprintf(json, sizeof(json), "{\"user\":\"%s\"}", user ? user : "null");
  forgo_http_json(ctx, 200, json);
}

TEST(middleware_user_data) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  ForgoHttpMiddleware mw[] = {mw_set_user_data};
  forgo_http_route_mw(&r, FORGO_HTTP_GET, "/whoami", mw, 1, handler_check_user_data);

  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/whoami"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "\"user\":\"admin_user\"") != NULL);
}

/* ========================================================================= */
/*  Response helper tests                                                     */
/* ========================================================================= */

TEST(response_json) {
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd};
  forgo_http_json(&ctx, 200, "{\"key\":\"val\"}");
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);

  ASSERT(strstr(buf, "HTTP/1.1 200 OK") != NULL);
  ASSERT(strstr(buf, "application/json") != NULL);
  ASSERT(strstr(buf, "{\"key\":\"val\"}") != NULL);
  ASSERT_EQ(ctx.responded, 1);
}

TEST(response_error) {
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd};
  forgo_http_error(&ctx, 400, "invalid_request");
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);

  ASSERT(strstr(buf, "400 Bad Request") != NULL);
  ASSERT(strstr(buf, "{\"error\":\"invalid_request\"}") != NULL);
}

TEST(response_html) {
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd};
  forgo_http_html(&ctx, 200, "<h1>Hello</h1>");
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);

  ASSERT(strstr(buf, "200 OK") != NULL);
  ASSERT(strstr(buf, "text/html") != NULL);
  ASSERT(strstr(buf, "<h1>Hello</h1>") != NULL);
}

TEST(response_redirect) {
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd};
  forgo_http_redirect(&ctx, "/login");
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);

  ASSERT(strstr(buf, "302 Found") != NULL);
  ASSERT(strstr(buf, "Location: /login") != NULL);
  ASSERT_EQ(ctx.responded, 1);
}

TEST(response_redirect_strips_control_chars) {
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd};
  forgo_http_redirect(&ctx, "/bad\r\nlocation");
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);

  /* Control chars should be stripped */
  ASSERT(strstr(buf, "Location: /badlocation") != NULL);
}

TEST(attack_long_redirect) {
  static char location[6000], buf[8000];
  memset(location, 'a', sizeof(location) - 1);
  location[0] = '/';
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd};
  forgo_http_redirect_extra(&ctx, location, "Set-Cookie: a=b\r\n");
  close(wfd);
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  /* All of it, and nothing from beyond it */
  char *l = strstr(buf, "\r\nLocation: ");
  ASSERT(l != NULL);
  ASSERT_EQ(strcspn(l + 12, "\r"), sizeof(location) - 1);
  ASSERT(strstr(buf, "\r\nSet-Cookie: a=b\r\n") != NULL);
  ASSERT_STR_EQ(buf + strlen(buf) - 4, "\r\n\r\n");
}

TEST(response_sse_begin) {
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd};
  int rc = forgo_http_sse_begin(&ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);

  ASSERT_EQ(rc, 0);
  ASSERT_EQ(ctx.keep_open, 1);
  ASSERT_EQ(ctx.responded, 1);
  ASSERT(strstr(buf, "200 OK") != NULL);
  ASSERT(strstr(buf, "text/event-stream") != NULL);
  ASSERT(strstr(buf, "keep-alive") != NULL);
}

TEST(response_extra_headers) {
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd};
  forgo_http_respond_extra(&ctx, 200, "application/json",
                           "X-Custom: foo\r\n", "{\"x\":1}");
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);

  ASSERT(strstr(buf, "X-Custom: foo") != NULL);
  ASSERT(strstr(buf, "{\"x\":1}") != NULL);
}

TEST(response_raw) {
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd};
  /* Body with an embedded NUL -- strlen would give 3, but we pass 7 */
  const char raw_body[] = {'h', 'i', '\0', '\xDE', '\xAD', '\x00', '\xFF'};
  forgo_http_respond_raw(&ctx, 200, "application/octet-stream",
                         raw_body, sizeof(raw_body));
  close(wfd);

  char buf[4096];
  int n = read_all(rfd, buf, sizeof(buf));
  close(rfd);

  ASSERT_EQ(ctx.responded, 1);
  ASSERT(strstr(buf, "HTTP/1.1 200 OK") != NULL);
  ASSERT(strstr(buf, "application/octet-stream") != NULL);
  ASSERT(strstr(buf, "Content-Length: 7") != NULL);
  /* Verify the full binary payload was written after the header */
  /* Find end of header (\r\n\r\n) and check 7 bytes follow */
  char *body_start = strstr(buf, "\r\n\r\n");
  ASSERT_NOT_NULL(body_start);
  body_start += 4;
  int body_bytes = n - (int)(body_start - buf);
  ASSERT_EQ(body_bytes, 7);
  ASSERT(body_start[0] == 'h');
  ASSERT(body_start[1] == 'i');
}

TEST(response_raw_null_body) {
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd};
  forgo_http_respond_raw(&ctx, 204, "application/octet-stream", NULL, 0);
  close(wfd);

  char buf[4096];
  int n = read_all(rfd, buf, sizeof(buf));
  close(rfd);

  ASSERT_EQ(ctx.responded, 1);
  ASSERT(strstr(buf, "204 No Content") != NULL);
  ASSERT(strstr(buf, "Content-Length: 0") != NULL);
  /* No body bytes after header */
  char *body_start = strstr(buf, "\r\n\r\n");
  ASSERT_NOT_NULL(body_start);
  body_start += 4;
  int body_bytes = n - (int)(body_start - buf);
  ASSERT_EQ(body_bytes, 0);
}

/* ========================================================================= */
/*  Status text tests                                                         */
/* ========================================================================= */

TEST(status_text_codes) {
  /* Test various status codes produce correct response lines */
  int codes[] = {200, 201, 204, 302, 400, 401, 403, 404, 405, 409, 413, 429, 431, 500, 503};
  const char *texts[] = {
    "200 OK", "201 Created", "204 No Content", "302 Found",
    "400 Bad Request", "401 Unauthorized", "403 Forbidden",
    "404 Not Found", "405 Method Not Allowed", "409 Conflict",
    "413 Content Too Large", "429 Too Many Requests",
    "431 Request Header Fields Too Large",
    "500 Internal Server Error", "503 Service Unavailable"
  };

  for (int i = 0; i < 15; i++) {
    int rfd;
    int wfd = make_pipe(&rfd);
    ForgoHttpCtx ctx = {.fd = wfd};
    forgo_http_respond(&ctx, codes[i], "text/plain", "test");
    close(wfd);

    char buf[4096];
    read_all(rfd, buf, sizeof(buf));
    close(rfd);

    ASSERT(strstr(buf, texts[i]) != NULL);
  }
}

/* ========================================================================= */
/*  Custom 404 handler test                                                   */
/* ========================================================================= */

TEST(custom_not_found) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_router_not_found(&r, handler_not_found);
  forgo_http_route(&r, FORGO_HTTP_GET, "/exists", handler_ok);

  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/nope"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "custom_not_found") != NULL);
}

/* ========================================================================= */
/*  Group route test                                                          */
/* ========================================================================= */

TEST(group_route) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  ForgoHttpMiddleware mw[] = {mw_passthrough};
  forgo_http_group_route(&r, "/api/v1", mw, 1, FORGO_HTTP_GET, "/users", handler_ok);

  ASSERT_EQ(r.route_count, 1);
  ASSERT_STR_EQ(r.routes[0].pattern, "/api/v1/users");
  ASSERT_EQ(r.routes[0].middleware_count, 1);

  mw_called = 0;
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/api/v1/users"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT_EQ(mw_called, 1);
  ASSERT(strstr(buf, "200 OK") != NULL);
}

/* ========================================================================= */
/*  Edge cases                                                                */
/* ========================================================================= */

TEST(empty_path) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_GET, "/", handler_ok);

  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = ""};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);

  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  /* Empty path normalizes to "/" which has 0 segments, should match "/" */
  ASSERT(strstr(buf, "200 OK") != NULL);
}

TEST(multi_method_same_path) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_GET, "/items", handler_ok);
  forgo_http_route(&r, FORGO_HTTP_POST, "/items", handler_with_param);

  /* GET should work */
  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/items"};
  forgo_http_dispatch(&r, &ctx);
  close(wfd);
  char buf[4096];
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "200 OK") != NULL);

  /* POST should also work (not 405) */
  wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx2 = {.fd = wfd, .method = "POST", .path = "/items"};
  forgo_http_dispatch(&r, &ctx2);
  close(wfd);
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "200 OK") != NULL);

  /* DELETE should 405 (path exists, method not registered) */
  wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx3 = {.fd = wfd, .method = "DELETE", .path = "/items"};
  forgo_http_dispatch(&r, &ctx3);
  close(wfd);
  read_all(rfd, buf, sizeof(buf));
  close(rfd);
  ASSERT(strstr(buf, "405") != NULL);
}

/* (SSE keep_open tested via dispatch_sse_keep_open below) */

/* ========================================================================= */
/*  SSE keep_open through dispatch                                            */
/* ========================================================================= */

static void handler_sse(ForgoHttpCtx *ctx) {
  forgo_http_sse_begin(ctx);
}

TEST(dispatch_sse_keep_open) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_route(&r, FORGO_HTTP_GET, "/events", handler_sse);

  int rfd;
  int wfd = make_pipe(&rfd);
  ForgoHttpCtx ctx = {.fd = wfd, .method = "GET", .path = "/events"};
  int keep = forgo_http_dispatch(&r, &ctx);
  close(wfd);
  close(rfd);

  ASSERT_EQ(keep, 1);
}

/* ========================================================================= */
/*  Default headers test                                                      */
/* ========================================================================= */

TEST(set_headers) {
  ForgoHttpRouter r;
  forgo_http_router_init(&r);
  forgo_http_router_set_headers(&r, "X-Test: yes\r\n");
  ASSERT_STR_EQ(r.default_headers, "X-Test: yes\r\n");
}

/* ========================================================================= */
/*  Main                                                                      */
/* ========================================================================= */

int main(void) {
  fprintf(stderr, "\n=== forgo_http tests ===\n\n");

  /* Router registration */
  RUN(router_init);
  RUN(route_registration);
  RUN(route_overflow);
  RUN(route_null_handler);
  RUN(route_null_pattern);

  /* Pattern parsing */
  RUN(pattern_segments);
  RUN(pattern_with_param);
  RUN(pattern_multi_param);

  /* Path matching */
  RUN(match_exact);
  RUN(match_parameterized);
  RUN(match_multi_param);
  RUN(match_static_before_param);
  RUN(match_no_partial);
  RUN(match_trailing_slash);
  RUN(match_root);

  /* Method filtering */
  RUN(method_mismatch);
  RUN(method_put_patch_combo);
  RUN(method_any);

  /* Param extraction */
  RUN(param_by_name);
  RUN(param_missing);

  /* Query extraction */
  RUN(query_basic);
  RUN(query_url_decode);
  RUN(query_missing);
  RUN(query_empty);
  RUN(query_null);
  RUN(query_int_present);
  RUN(query_int_default);
  RUN(query_arena_overflow);

  /* Body extraction */
  RUN(body_basic);
  RUN(body_url_decode);
  RUN(body_missing);
  RUN(body_null);
  RUN(body_int);
  RUN(body_arena_overflow);

  /* Cookie extraction */
  RUN(cookie_middle);
  RUN(cookie_end);
  RUN(cookie_first);
  RUN(cookie_missing);
  RUN(cookie_null_header);

  /* Middleware */
  RUN(middleware_passthrough);
  RUN(middleware_short_circuit);
  RUN(middleware_ordering);
  RUN(middleware_user_data);

  /* Response helpers */
  RUN(response_json);
  RUN(response_error);
  RUN(response_html);
  RUN(response_redirect);
  RUN(response_redirect_strips_control_chars);
  RUN(attack_long_redirect);
  RUN(response_sse_begin);
  RUN(response_extra_headers);
  RUN(response_raw);
  RUN(response_raw_null_body);

  /* Status codes */
  RUN(status_text_codes);

  /* Custom 404 */
  RUN(custom_not_found);

  /* Group routes */
  RUN(group_route);

  /* Multi-method routing */
  RUN(multi_method_same_path);

  /* Edge cases */
  RUN(empty_path);
  RUN(set_headers);
  RUN(dispatch_sse_keep_open);

  return test_summary();
}
