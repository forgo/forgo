/*
    forgo-auth-server - OAuth 2.0 Authorization Server
    ==================================================

    A minimal, efficient HTTP server that wraps the forgo_auth_oauth library.
    Single-threaded, blocking accept loop (Connection: close per request).

    Endpoints:
        GET  /.well-known/oauth-authorization-server        -> Discovery (RFC 8414)
        GET  /.well-known/jwks.json                         -> JWKS
        GET  /oauth/authorize                               -> Authorization page
        POST /oauth/authorize                               -> Approve & redirect
        POST /oauth/token                                   -> Token endpoint
        POST /oauth/revoke                                  -> Token revocation (RFC 7009)
        POST /oauth/introspect                              -> Token introspection (RFC 7662)
        POST /oauth/device/code                             -> Device authorization
        GET  /oauth/device                                  -> Device verification page
        POST /oauth/device                                  -> Approve device code
        GET  /oauth/{client_id}/.well-known/openid-configuration -> Per-client discovery
        GET  /oauth/{client_id}/jwks.json                   -> Per-client JWKS
        GET  /admin/                                        -> Admin dashboard
        GET  /api/v1/health                                 -> Liveness probe
        GET  /api/v1/ready                                  -> Readiness probe
        *    /api/v1/clients[/...]                          -> Client CRUD
        *    /api/v1/scopes[/...]                           -> Scope CRUD
        *    /api/v1/roles[/...]                            -> Role CRUD
        POST /api/v1/config/reload                          -> Config reload

    Build:
        make forgo-auth-server       (from repo root)

    Run:
        ./build/bin/forgo-auth-server --port 8080 --alg EdDSA
        ./build/bin/forgo-auth-server --config /etc/forgo-auth/config.json

    NOTE: No TLS -- run behind a reverse proxy (nginx, caddy) in production.
*/

#define _GNU_SOURCE /* strcasestr, sigaction, struct timeval */

#include "forgo_auth_admin.h"
#include "forgo_auth_records.h"
#include "forgo_auth_store_rules.h"
#include "forgo_auth_config.h"
#include "forgo_crypto.h"
#include "forgo_auth_email.h"
#include "forgo_http.h"
#include "forgo_http_server.h"
#include "forgo_auth_keyring.h"
#include "forgo_auth_oauth.h"
#include "forgo_auth_store.h"
#include "forgo_auth_util.h"
#include "forgo_auth_vault.h"
#include "forgo_base64url.h"
#include "forgo_json.h"
#include "forgo_tpl.h"

#include <errno.h>
#include <fcntl.h>
#include <ctype.h>
#include <ftw.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <poll.h>
#include <unistd.h>

/* ========================================================================= */
/*  Base64 decode (for Basic auth header)                                    */
/* ========================================================================= */

static const uint8_t b64_table[256] = {
    ['A'] = 0,  ['B'] = 1,  ['C'] = 2,  ['D'] = 3,  ['E'] = 4,  ['F'] = 5,
    ['G'] = 6,  ['H'] = 7,  ['I'] = 8,  ['J'] = 9,  ['K'] = 10, ['L'] = 11,
    ['M'] = 12, ['N'] = 13, ['O'] = 14, ['P'] = 15, ['Q'] = 16, ['R'] = 17,
    ['S'] = 18, ['T'] = 19, ['U'] = 20, ['V'] = 21, ['W'] = 22, ['X'] = 23,
    ['Y'] = 24, ['Z'] = 25, ['a'] = 26, ['b'] = 27, ['c'] = 28, ['d'] = 29,
    ['e'] = 30, ['f'] = 31, ['g'] = 32, ['h'] = 33, ['i'] = 34, ['j'] = 35,
    ['k'] = 36, ['l'] = 37, ['m'] = 38, ['n'] = 39, ['o'] = 40, ['p'] = 41,
    ['q'] = 42, ['r'] = 43, ['s'] = 44, ['t'] = 45, ['u'] = 46, ['v'] = 47,
    ['w'] = 48, ['x'] = 49, ['y'] = 50, ['z'] = 51, ['0'] = 52, ['1'] = 53,
    ['2'] = 54, ['3'] = 55, ['4'] = 56, ['5'] = 57, ['6'] = 58, ['7'] = 59,
    ['8'] = 60, ['9'] = 61, ['+'] = 62, ['/'] = 63, ['-'] = 62, ['_'] = 63,
};

static size_t b64_decode(const char *in, uint8_t *out, size_t out_cap) {
  size_t len = strlen(in);
  size_t o = 0;
  uint32_t acc = 0;
  int bits = 0;
  for (size_t i = 0; i < len; i++) {
    char c = in[i];
    if (c == '=' || c == '\0')
      break;
    if (c == ' ' || c == '\n' || c == '\r')
      continue;
    acc = (acc << 6) | b64_table[(unsigned char)c];
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (o < out_cap)
        out[o++] = (uint8_t)(acc >> bits);
    }
  }
  return o;
}

/* ========================================================================= */
/*  Global state                                                             */
/* ========================================================================= */

static volatile sig_atomic_t running = 1;
static volatile sig_atomic_t reload_requested = 0;

static ForgoAuthConfig g_config;
static ForgoAuthOAuthServer *g_srv = NULL;
static ForgoAuthStore *g_store = NULL;
static ForgoAuthAdminCtx g_admin;
static ForgoHttpRouter g_router;
static const char *g_dev_assets_path = NULL;

/* Encrypts what is secret in the store. Its keys come from encryption_key. */
static ForgoAuthVault g_vault;

static pid_t g_supervisor; /* 0 without workers */

/* Old admin token for grace period during rotation (60s) */
static char g_old_admin_token[FORGO_AUTH_CONFIG_MAX_STR];
static time_t g_old_admin_token_expires = 0;

/* Security headers — built at startup, swapped per-route for CORS */
static char g_static_headers[256];
static char g_public_headers[2048];
static char g_admin_headers[2048];

/* Helper: returns "; Secure" when secure_cookies is enabled */
static const char *secure_flag(void) {
  return g_config.secure_cookies ? "; Secure" : "";
}

/* ========================================================================= */
/*  SSE (Server-Sent Events) connection tracking                             */
/* ========================================================================= */

#define SSE_MAX_CONNS_ADMIN 32
#define SSE_HEARTBEAT_SEC 15
#define SSE_STATS_INTERVAL_SEC 30

typedef struct {
  int fd;
  int last_seq;      /* audit ring buffer sequence at last send */
  time_t last_write; /* for heartbeat scheduling */
  char user_id[FORGO_AUTH_STORE_MAX_ID]; /* empty for admin SSE conns */
  char session_id[128]; /* the cookie it was opened with, if any */
} SseConn;

static ForgoHttpServer *g_http;

static SseConn g_sse_admin[SSE_MAX_CONNS_ADMIN];
static int g_sse_count_admin = 0;
static int g_sse_gen_stats =
    0; /* incremented on mutations, triggers stats push */
static int g_sse_gen_users =
    0; /* incremented on user changes, triggers user list push */
static int g_sse_gen_sessions = 0; /* incremented on session changes */

/* User-facing SSE (account page live updates) */
#define SSE_MAX_CONNS_USER 256
#define SSE_MAX_CONNS_EACH 6 /* for one user: tabs */

static SseConn g_sse_user[SSE_MAX_CONNS_USER];
static int g_sse_count_user = 0;
static int g_sse_gen_domains =
    0; /* incremented on domain mutations, triggers user push */

/* Entity change buffer for smart SSE (coalesced user updates) */
#define SSE_ENTITY_BUF_MAX 64

typedef struct {
  char id[FORGO_AUTH_STORE_MAX_ID];
  int action; /* 0=updated, 1=created, 2=deleted */
} SseEntityChange;

static SseEntityChange g_sse_entity_buf[SSE_ENTITY_BUF_MAX];
static int g_sse_entity_buf_count = 0;
static int g_sse_entity_overflow = 0;
static void sse_buffer_entity(const char *id, int action);

/* Session change buffer for smart SSE (granular session updates) */
#define SSE_SESSION_BUF_MAX 32

typedef struct {
  char session_id[64];
  char user_id[FORGO_AUTH_STORE_MAX_ID];
  int action; /* 0=created, 1=deleted */
} SseSessionChange;

static SseSessionChange g_sse_session_buf[SSE_SESSION_BUF_MAX];
static int g_sse_session_buf_count = 0;
static int g_sse_session_overflow = 0;

static void sse_buffer_session(const char *session_id, const char *user_id,
                               int action) {
  if (g_sse_session_buf_count >= SSE_SESSION_BUF_MAX) {
    g_sse_session_overflow = 1;
    return;
  }
  SseSessionChange *c = &g_sse_session_buf[g_sse_session_buf_count++];
  snprintf(c->session_id, sizeof(c->session_id), "%s",
           session_id ? session_id : "");
  snprintf(c->user_id, sizeof(c->user_id), "%s", user_id ? user_id : "");
  c->action = action;
}

/* ========================================================================= */
/*  CLI Arguments                                                            */
/* ========================================================================= */

/* Maximum pre-fork workers */
#define MAX_WORKERS 64

typedef struct {
  int port;
  const char *issuer;
  const char *key_path;
  int alg;
  const char *config_path;
  int workers;
  const char *dev_assets;
  const char *store_uri;
  const char *bind;
  const char *alg_name;
  const char *backup; /* where to */
  int dev;            /* --dev: bootstrap a fully working local dev server */
} CliArgs;

static CliArgs parse_args(int argc, char **argv) {
  CliArgs c = {.port = -1, .alg = -1, .workers = -1};
  const struct {
    const char *name;
    const char **text;
    int *number;
  } VALUES[] = {
      {"--port", NULL, &c.port},
      {"--workers", NULL, &c.workers},
      {"--bind", &c.bind, NULL},
      {"--issuer", &c.issuer, NULL},
      {"--key", &c.key_path, NULL},
      {"--alg", &c.alg_name, NULL},
      {"--config", &c.config_path, NULL},
      {"--store", &c.store_uri, NULL},
      {"--dev-assets", &c.dev_assets, NULL},
      {"--backup", &c.backup, NULL},
  };

  for (int i = 1; i < argc; i++) {
    size_t v = 0;
    while (v < sizeof(VALUES) / sizeof(VALUES[0]) &&
           strcmp(argv[i], VALUES[v].name) != 0)
      v++;
    if (v < sizeof(VALUES) / sizeof(VALUES[0])) {
      const char *value = i + 1 < argc ? argv[++i] : "";
      size_t digits = strspn(value, "0123456789");
      if (!*value || (VALUES[v].number &&
                      (value[digits] || digits > 5 || atoi(value) > 65535))) {
        fprintf(stderr, "forgo: ERROR: %s needs %s\n", VALUES[v].name,
                VALUES[v].number ? "a number" : "a value");
        exit(2);
      }
      if (VALUES[v].number)
        *VALUES[v].number = atoi(value);
      else
        *VALUES[v].text = value;
      if (c.alg_name)
        c.alg = FORGO_AUTH_OAUTH_ALG_EDDSA; /* only EdDSA supported */
    } else if (strcmp(argv[i], "--dev") == 0) {
      c.dev = 1;
    } else if (strcmp(argv[i], "--version") == 0 ||
               strcmp(argv[i], "-v") == 0) {
#ifndef FORGO_VERSION
#define FORGO_VERSION "dev"
#endif
      fprintf(stderr, "forgo-auth-server %s\n", FORGO_VERSION);
      exit(0);
    } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
      fprintf(
          stderr,
          "Usage: forgo-auth-server [options]\n"
          "  --port <N>         Listen port (default: 8080)\n"
          "  --bind <address>   Listen on this address only (default: all, "
          "with --dev 127.0.0.1)\n"
          "  --issuer <URL>     Issuer URL (default: http://localhost:<port>)\n"
          "  --key <path>       PEM private key file (default: auto-generate)\n"
          "  --alg <alg>        Signing algorithm: EdDSA (default: EdDSA)\n"
          "  --config <path>    Config file path (JSON)\n"
          "  --store <uri>      Storage backend URI (see below)\n"
          "  --dev              Bootstrap a local dev server (in-memory store, "
          "localhost issuer, dev-token admin). NOT FOR PRODUCTION.\n"
          "  --backup <file>    Copy the SQLite database there, and end. It "
          "may be in use.\n"
          "  --dev-assets <dir> Serve web assets from filesystem (hot-reload)\n"
          "  --workers <N>      Number of pre-fork worker processes (default: "
          "1)\n"
          "  -v, --version      Show version\n"
          "  -h, --help         Show this help\n"
          "\n"
          "Storage backends:\n"
          "  memory             In-memory (default, no persistence)\n"
          "  sqlite:path.db     SQLite file (compile with SQLITE=1)\n"
          "  postgres://...     PostgreSQL connection string (compile with "
          "POSTGRES=1)\n"
          "\n"
          "Environment variables:\n"
          "  FORGO_AUTH_ISSUER      Issuer URL\n"
          "  FORGO_AUTH_PORT        Listen port\n"
          "  FORGO_AUTH_BIND        Address to listen on\n"
          "  FORGO_AUTH_ALG         Signing algorithm\n"
          "  FORGO_AUTH_KEY         PEM key file path\n"
          "  FORGO_AUTH_ADMIN_TOKEN Admin API bearer token\n"
          "  FORGO_AUTH_ACCESS_TTL  Access token TTL (seconds)\n"
          "  FORGO_AUTH_CODE_TTL    Auth code TTL (seconds)\n"
          "  FORGO_AUTH_DEVICE_TTL  Device code TTL (seconds)\n"
          "  FORGO_AUTH_KEY_PEM     The private key itself, instead of a file\n"
          "  FORGO_AUTH_STORE       Storage backend URI\n"
          "  FORGO_AUTH_WORKERS     Number of pre-fork worker processes\n"
          "  FORGO_AUTH_TRUSTED_PROXIES  Proxies whose X-Forwarded-For is "
          "believed\n");
      exit(0);
    } else {
      /* Not what somebody wanted, such as --store=... */
      fprintf(stderr, "forgo: ERROR: unknown option %s. See --help\n", argv[i]);
      exit(2);
    }
  }
  return c;
}

/* ========================================================================= */
/*  URL / Form Parsing                                                       */
/* ========================================================================= */

static void url_encode(const char *src, char *dst, size_t dst_cap) {
  static const char hex[] = "0123456789ABCDEF";
  size_t j = 0;
  for (size_t i = 0; src[i] && j < dst_cap - 3; i++) {
    unsigned char c = (unsigned char)src[i];
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
        c == '~') {
      dst[j++] = (char)c;
    } else {
      dst[j++] = '%';
      dst[j++] = hex[c >> 4];
      dst[j++] = hex[c & 0x0F];
    }
  }
  dst[j] = '\0';
}

/* HTML-escape a string for safe interpolation into HTML text and attributes.
   Escapes: < > & " ' to prevent XSS. */
static void html_escape(const char *src, char *dst, size_t dst_cap) {
  size_t j = 0;
  for (size_t i = 0; src[i] && j < dst_cap - 6; i++) {
    switch (src[i]) {
    case '<':
      memcpy(dst + j, "&lt;", 4);
      j += 4;
      break;
    case '>':
      memcpy(dst + j, "&gt;", 4);
      j += 4;
      break;
    case '&':
      memcpy(dst + j, "&amp;", 5);
      j += 5;
      break;
    case '"':
      memcpy(dst + j, "&quot;", 6);
      j += 6;
      break;
    case '\'':
      memcpy(dst + j, "&#39;", 5);
      j += 5;
      break;
    default:
      dst[j++] = src[i];
      break;
    }
  }
  dst[j] = '\0';
}

/* Validate a redirect URL is safe: must be a relative path (starts with /),
   no protocol scheme, no control characters. Returns 0 on success. */
static int sanitize_redirect_url(const char *url, char *out, size_t cap) {
  out[0] = '\0';
  if (!url || !url[0])
    return -1;
  /* Must start with / */
  if (url[0] != '/')
    return -1;
  /* Reject protocol-relative URLs (//evil.com). Browsers read a backslash as
     a slash. */
  if (url[1] == '/' || strchr(url, '\\'))
    return -1;
  /* Reject control characters (prevents header injection via \r\n) */
  for (size_t i = 0; url[i]; i++) {
    if ((unsigned char)url[i] < 0x20 || (unsigned char)url[i] == 0x7f)
      return -1;
  }
  if ((size_t)snprintf(out, cap, "%s", url) >= cap) {
    out[0] = '\0';
    return -1;
  }
  return 0;
}

/* Undo the form encoding of a text, in place. One that can't be encoded stays
   as it is. */
static void form_decode(char *text) {
  for (const char *p = text; *p; p++)
    if (*p == '%' &&
        !(isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2])))
      return;
  char *out = text;
  for (const char *p = text; *p; p++) {
    char hex[3] = {p[0] == '%' ? p[1] : 0, p[0] == '%' ? p[2] : 0, 0};
    if (hex[0]) {
      *out++ = (char)strtol(hex, NULL, 16);
      p += 2;
    } else {
      *out++ = *p == '+' ? ' ' : *p;
    }
  }
  *out = '\0';
}

/* Parse Basic auth: "Basic base64(client_id:client_secret)", each of the two
   form-encoded (RFC 6749 section 2.3.1) */
static int parse_basic_auth(const char *header, char *id, size_t id_cap,
                            char *secret, size_t secret_cap) {
  id[0] = secret[0] = '\0';
  if (strncmp(header, "Basic ", 6) != 0)
    return -1;

  uint8_t decoded[512] = {0};
  size_t dlen = b64_decode(header + 6, decoded, sizeof(decoded) - 1);
  if (dlen == 0)
    return -1;
  decoded[dlen] = '\0';

  char *colon = strchr((char *)decoded, ':');
  if (!colon)
    return -1;
  *colon = '\0';

  form_decode((char *)decoded);
  form_decode(colon + 1);
  snprintf(id, id_cap, "%s", (char *)decoded);
  snprintf(secret, secret_cap, "%s", colon + 1);
  return 0;
}

/* Extract Bearer token from Authorization header */
static int parse_bearer_token(const char *header, char *out, size_t cap) {
  if (strncmp(header, "Bearer ", 7) != 0)
    return -1;
  snprintf(out, cap, "%s", header + 7);
  return 0;
}


/* Forward declarations for HTML page helpers (defined later) */
static void http_status_page(ForgoHttpCtx *ctx, int status, const char *title,
                             const char *body_html, const char *link_href,
                             const char *link_text);
static void http_status_page_with_headers(
    ForgoHttpCtx *ctx, int status, const char *extra_headers, const char *title,
    const char *body_html, const char *link_href, const char *link_text);
static void user_sse_kick(const char *user_id, const char *reason);
static void user_sse_kick_session(const char *session_id, const char *reason);
static void user_sse_notify_authorization_change(const char *user_id);

/* ========================================================================= */
/*  Embedded Web Assets (generated at build time)                            */
/* ========================================================================= */

#include "web_assets.c"

/* Send a page made from an embedded template. extra is more header lines. */
static void send_page(ForgoHttpCtx *ctx, int status,
                      const unsigned char *template, const ForgoTplVar *vars,
                      int num_vars, const char *extra) {
  char *html = forgo_tpl_render_new((const char *)template, vars, num_vars);
  if (!html) {
    forgo_http_respond(ctx, 500, "text/plain", "Internal Server Error");
    return;
  }
  forgo_http_respond_extra(ctx, status, "text/html; charset=utf-8", extra,
                           html);
  free(html);
}

/* ========================================================================= */
/*  Session Cookies                                                          */
/* ========================================================================= */

#define SESSION_TTL_ADMIN 3600 /* 1 hour */

/* What the cookie's signature is over: "<expiry_hex>.<random_hex>" */
static void sign_session(const char *payload, size_t len, char mac_hex[65]) {
  uint8_t mac[32];
  forgo_crypto_hmac_sha256(g_vault.admin_session, 32, (const uint8_t *)payload,
                           len, mac);
  for (int i = 0; i < 32; i++)
    snprintf(mac_hex + i * 2, 3, "%02x", mac[i]);
}

/* Create session cookie: "<expiry_hex>.<random_hex>.<hmac_hex>"
   Uses the derived admin_session key (not the raw admin token). */
static void create_session_cookie(char *out, size_t cap) {
  uint8_t id[16];
  forgo_crypto_random_bytes(id, sizeof(id));
  char payload[64];
  int n = snprintf(payload, sizeof(payload), "%llx.",
                   (long long)time(NULL) + SESSION_TTL_ADMIN);
  for (int i = 0; i < 16; i++)
    n += snprintf(payload + n, sizeof(payload) - (size_t)n, "%02x", id[i]);
  char mac_hex[65];
  sign_session(payload, (size_t)n, mac_hex);
  snprintf(out, cap, "%s.%s", payload, mac_hex);
}

/* A logged-out cookie, as it is in the store's list of revoked tokens. */
static void session_revocation_id(const char *cookie, char out[48]) {
  uint8_t hash[32];
  forgo_crypto_sha256(cookie, strlen(cookie), hash);
  int n = snprintf(out, 48, "admin:");
  for (int i = 0; i < 20; i++)
    n += snprintf(out + n, 48 - (size_t)n, "%02x", hash[i]);
}

/* Verify session cookie. Returns when it expires, or 0 if it isn't valid. */
static time_t verify_session_cookie(const char *cookie) {
  const char *dot = cookie ? strrchr(cookie, '.') : NULL;
  if (!dot || strlen(dot + 1) != 64)
    return 0;
  char mac_hex[65];
  sign_session(cookie, (size_t)(dot - cookie), mac_hex);
  if (forgo_crypto_constant_time_cmp(dot + 1, mac_hex, 64) != 0)
    return 0;
  time_t expiry = (time_t)strtoll(cookie, NULL, 16);
  if (expiry <= time(NULL))
    return 0;
  /* If the store can't say, it isn't valid either */
  char id[48];
  session_revocation_id(cookie, id);
  return g_store->ops->is_token_revoked(g_store, id) == 0 ? expiry : 0;
}

/* ========================================================================= */
/*  Static Asset Serving                                                     */
/* ========================================================================= */

static const char *content_type_for_ext(const char *path) {
  const char *dot = strrchr(path, '.');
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

/* Map a URL path to a filename for dev-assets lookup */
static const char *dev_asset_filename(const char *url_path) {
  /* /static/foo.js -> foo.js */
  if (strncmp(url_path, "/static/", 8) == 0)
    return url_path + 8;
  /* /admin/ -> admin.html */
  if (strcmp(url_path, "/admin/") == 0)
    return "admin.html";
  if (strcmp(url_path, "/admin/login") == 0)
    return "login.html";
  if (strcmp(url_path, "/authorize") == 0)
    return "authorize.html";
  if (strcmp(url_path, "/device") == 0)
    return "device.html";
  if (strcmp(url_path, "/device/ok") == 0)
    return "device_ok.html";
  if (strcmp(url_path, "/device/err") == 0)
    return "device_err.html";
  if (strcmp(url_path, "/login") == 0)
    return "user_login.html";
  if (strcmp(url_path, "/register") == 0)
    return "register.html";
  if (strncmp(url_path, "/invite/", 8) == 0)
    return "invite.html";
  if (strcmp(url_path, "/account") == 0)
    return "account.html";
  if (strcmp(url_path, "/components") == 0)
    return "components_showcase.html";
  return NULL;
}

/* Make room for more bytes, and a NUL after them. Returns -1 if there is no
   memory: buf is as it was then. */
static int make_room(char **buf, size_t *cap, size_t len, size_t more) {
  size_t want = *cap;
  while (len + more + 1 > want)
    want *= 2;
  if (want == *cap)
    return 0;
  char *p = realloc(*buf, want);
  if (!p)
    return -1;
  *buf = p;
  *cap = want;
  return 0;
}

/* Resolve {{> path}} partial includes for dev-assets HTML files.
   Returns a new malloc'd buffer with includes resolved (caller frees),
   or the original buf if no includes were found or there is no memory (caller
   must handle). */
static char *resolve_dev_includes(char *buf, ssize_t len,
                                  const char *base_dir) {
  if (!memmem(buf, (size_t)len, "{{>", 3))
    return buf; /* no includes — return original */

  size_t cap = (size_t)len * 2 + 4096;
  char *result = malloc(cap);
  if (!result)
    return buf;
  size_t pos = 0;

  const char *p = buf;
  const char *end = buf + len;

  while (p < end) {
    if (p + 3 < end && p[0] == '{' && p[1] == '{' && p[2] == '>') {
      const char *path_start = p + 3;
      while (path_start < end && *path_start == ' ')
        path_start++;

      const char *cl = strstr(path_start, "}}");
      if (!cl || cl > end) {
        if (make_room(&result, &cap, pos, 1) != 0) {
          free(result);
          return buf;
        }
        result[pos++] = *p++;
        continue;
      }

      const char *path_end = cl;
      while (path_end > path_start && path_end[-1] == ' ')
        path_end--;

      size_t plen = (size_t)(path_end - path_start);
      char inc_path[1024];
      snprintf(inc_path, sizeof(inc_path), "%s/%.*s", base_dir, (int)plen,
               path_start);

      int inc_fd = open(inc_path, O_RDONLY);
      if (inc_fd < 0) {
        fprintf(stderr, "dev-assets: warning: cannot include '%s'\n", inc_path);
        p = cl + 2;
        continue;
      }

      struct stat inc_st;
      if (fstat(inc_fd, &inc_st) != 0 || !S_ISREG(inc_st.st_mode)) {
        close(inc_fd);
        p = cl + 2;
        continue;
      }

      char *inc_buf = malloc((size_t)inc_st.st_size);
      if (!inc_buf) {
        close(inc_fd);
        p = cl + 2;
        continue;
      }

      ssize_t inc_n = read(inc_fd, inc_buf, (size_t)inc_st.st_size);
      close(inc_fd);

      if (inc_n > 0) {
        if (make_room(&result, &cap, pos, (size_t)inc_n) != 0) {
          free(inc_buf);
          free(result);
          return buf;
        }
        memcpy(result + pos, inc_buf, (size_t)inc_n);
        pos += (size_t)inc_n;
      }
      free(inc_buf);

      p = cl + 2;
      continue;
    }

    if (make_room(&result, &cap, pos, 1) != 0) {
      free(result);
      return buf;
    }
    result[pos++] = *p++;
  }

  result[pos] = '\0';
  free(buf);
  return result;
}

/* Serve a file from the dev-assets directory. Returns 0 if served. */
static int serve_dev_asset(ForgoHttpCtx *ctx, const char *url_path) {
  if (!g_dev_assets_path)
    return -1;

  const char *rel = dev_asset_filename(url_path);
  if (!rel)
    return -1;

  char fpath[1024];
  snprintf(fpath, sizeof(fpath), "%s/%s", g_dev_assets_path, rel);

  int file_fd = open(fpath, O_RDONLY);
  if (file_fd < 0)
    return -1;

  struct stat st;
  if (fstat(file_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(file_fd);
    return -1;
  }

  char *buf = malloc((size_t)st.st_size + 1);
  if (!buf) {
    close(file_fd);
    return -1;
  }

  ssize_t n = read(file_fd, buf, (size_t)st.st_size);
  close(file_fd);
  if (n <= 0) {
    free(buf);
    return -1;
  }
  buf[n] = '\0';

  const char *ctype = content_type_for_ext(fpath);

  /* Resolve {{> path}} includes in HTML files */
  if (strstr(ctype, "text/html")) {
    buf = resolve_dev_includes(buf, n, g_dev_assets_path);
    /* Inject hot reload script before </body> */
    const char *hot_tag =
        "<script src=\"/static/shared/hot-reload.js\"></script>";
    const char *body_end = strstr(buf, "</body>");
    if (body_end) {
      size_t prefix_len = (size_t)(body_end - buf);
      size_t tag_len = strlen(hot_tag);
      size_t tail_len = strlen(body_end);
      char *newbuf = malloc(prefix_len + tag_len + tail_len + 1);
      if (newbuf) {
        memcpy(newbuf, buf, prefix_len);
        memcpy(newbuf + prefix_len, hot_tag, tag_len);
        memcpy(newbuf + prefix_len + tag_len, body_end, tail_len + 1);
        free(buf);
        buf = newbuf;
      }
    }
  }

  forgo_http_respond(ctx, 200, ctype, buf);
  free(buf);
  return 0;
}

/* Try serving a static embedded asset. Returns 0 if served. */
static int serve_static_asset(ForgoHttpCtx *ctx, const char *url_path) {
  /* Try dev assets first */
  if (g_dev_assets_path && !strstr(url_path, "..") &&
      serve_dev_asset(ctx, url_path) == 0)
    return 0;

  for (int i = 0; i < WEB_ASSET_COUNT; i++) {
    if (strcmp(url_path, web_assets[i].path) != 0)
      continue;
    const char *data = (const char *)web_assets[i].data;
    if (strncmp(url_path, "/static/", 8) != 0) {
      forgo_http_respond(ctx, 200, web_assets[i].content_type, data);
      return 0;
    }
    /* Browsers keep these, and ask whether they are still the same: a page
       has dozens of them */
    static char tags[WEB_ASSET_COUNT][24];
    if (!tags[i][0]) {
      uint8_t hash[32];
      forgo_crypto_sha256(data, strlen(data), hash);
      tags[i][0] = '"';
      forgo_base64url_encode(hash, 15, tags[i] + 1, sizeof(tags[i]) - 2);
      strcat(tags[i], "\"");
    }
    int same = ctx->if_none_match && strstr(ctx->if_none_match, tags[i]);
    char extra[64];
    snprintf(extra, sizeof(extra), "ETag: %s\r\n", tags[i]);
    ctx->_default_headers = g_static_headers;
    forgo_http_respond_extra(ctx, same ? 304 : 200, web_assets[i].content_type,
                             extra, same ? NULL : data);
    return 0;
  }
  return -1;
}

/* ========================================================================= */
/*  Forward Declarations                                                     */
/* ========================================================================= */

/* Where a login leads: long enough for an authorization request */
#define RETURN_TO_MAX 2560

static const char *validate_user_session(ForgoHttpCtx *ctx);
static const char *validate_user_session_any(ForgoHttpCtx *ctx);
static int has_admin_session(ForgoHttpCtx *ctx);
static int create_user_session_ttl(const char *user_id, const char *auth_method,
                                   int ttl, const char *ip,
                                   const char *user_agent, char *session_id_out,
                                   size_t cap);
static int create_user_session(const char *user_id, const char *auth_method,
                               const char *ip, const char *user_agent,
                               char *session_id_out, size_t cap);
static void network_of(const char *ip, char out[INET6_ADDRSTRLEN]);
static void handle_login_post(ForgoHttpCtx *ctx);
static void base32_encode(const uint8_t *data, size_t len, char *out,
                          size_t out_cap);

/* ========================================================================= */
/*  Email                                                                    */
/* ========================================================================= */

#define MAIL_MAX 16 /* being sent at a time, by each worker */
#define MAIL_SEC 30 /* for each */

static int g_mail_children;

/* Send in a process of its own: a mail server may be slow, or not there, and
   other requests don't wait for it. Returns -1 if it isn't even tried. */
static int send_email(const char *type, const char *to, const char *subject,
                      const char *code, const char *link,
                      const ForgoAuthStoreUser *user) {
  ForgoAuthEmailConfig cfg = {
      .webhook_url = g_config.email_webhook,
      .smtp_host = g_config.smtp_host,
      .smtp_port = g_config.smtp_port,
      .smtp_from = g_config.smtp_from,
      .webhook_secret = g_config.email_webhook_secret,
  };
  if (!g_config.email_webhook[0] && !g_config.smtp_host[0]) {
    /* Only written to the log */
    forgo_auth_email_send(&cfg, type, to, subject, code, link, user->user_id,
                          user->username);
    return 0;
  }
  if (g_mail_children >= MAIL_MAX) {
    fprintf(stderr, "forgo-auth-server: %s email dropped: %d are being sent\n",
            type, MAIL_MAX);
    return -1;
  }
  pid_t pid = fork();
  if (pid < 0) {
    perror("fork");
    return -1;
  }
  if (pid > 0) {
    g_mail_children++;
    return 0;
  }
  /* The store and the clients stay the parent's: only close them here */
  for (int fd = 3; fd < 4096; fd++)
    close(fd);
  signal(SIGTERM, SIG_DFL);
  signal(SIGINT, SIG_DFL);
  alarm(MAIL_SEC);
  if (forgo_auth_email_send(&cfg, type, to, subject, code, link, user->user_id,
                            user->username) != 0)
    fprintf(stderr, "forgo-auth-server: %s email was not sent\n", type);
  _exit(0);
}

static void reap_mail(void);

/* Whether there is room for one more. To be asked before its turn is taken: the
   next one is a minute later. */
static int can_send_email(void) {
  reap_mail();
  if (g_mail_children < MAIL_MAX)
    return 1;
  fprintf(stderr, "forgo-auth-server: no more emails now: %d are being sent\n",
          MAIL_MAX);
  return 0;
}

static void reap_mail(void) {
  while (g_mail_children > 0 && waitpid(-1, NULL, WNOHANG) > 0)
    g_mail_children--;
}

/* A code sent by email works once, for this long. A new one is only made once
   this one is used, or has less than EMAIL_CODE_RENEW_SEC left.

   It is 8 characters of 32, one of a million million, so nobody guesses it and
   guesses needn't be counted. If they were, anyone could use up the code that
   somebody else waits for, or lock them out. */
#define EMAIL_CODE_SEC 900
#define EMAIL_CODE_RENEW_SEC 300
#define EMAIL_CODE_GAP_SEC 60 /* between two mails */
#define EMAIL_CODE_LEN 8
#define EMAIL_CODE_CHARS "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

static void email_code(const ForgoAuthStoreEmailCode *c, const uint8_t key[32],
                       char out[EMAIL_CODE_LEN + 1]) {
  char input[256];
  int n = snprintf(input, sizeof(input), "%s:%s:%s", c->user_id, c->purpose,
                   c->nonce);
  uint8_t mac[32];
  forgo_crypto_hmac_sha256(key, 32, (const uint8_t *)input, (size_t)n, mac);
  for (int i = 0; i < EMAIL_CODE_LEN; i++)
    out[i] = EMAIL_CODE_CHARS[mac[i] % 32];
  out[EMAIL_CODE_LEN] = '\0';
}

/* The code to send now. Returns 0 to send it, 1 if that was just done, or -1 if
   there is none for now: the last one was just used, or the store failed. */
static int email_code_start(const char *user_id, const char *purpose,
                            const uint8_t key[32],
                            char out[EMAIL_CODE_LEN + 1]) {
  const ForgoAuthStoreOps *ops = g_store->ops;
  time_t now = time(NULL);
  ForgoAuthStoreEmailCode c = {.expires_at = now + EMAIL_CODE_SEC};
  uint8_t nonce[16];
  if (forgo_crypto_random_bytes(nonce, sizeof(nonce)) != 0)
    return -1;
  for (int i = 0; i < 16; i++)
    snprintf(c.nonce + i * 2, 3, "%02x", nonce[i]);
  snprintf(c.user_id, sizeof(c.user_id), "%s", user_id);
  snprintf(c.purpose, sizeof(c.purpose), "%s", purpose);
  ops->add_email_code(g_store, &c, now + EMAIL_CODE_RENEW_SEC);

  const ForgoAuthStoreEmailCode *found =
      ops->find_email_code(g_store, user_id, purpose);
  if (!found || found->used)
    return -1;
  email_code(found, key, out);
  return ops->take_email_send(g_store, user_id, purpose, now,
                              EMAIL_CODE_GAP_SEC) == 0
             ? 0
             : 1;
}

/* Use up a code. Returns 0 if it was the right one. */
static int email_code_check(const char *user_id, const char *purpose,
                            const uint8_t key[32], const char *typed) {
  const ForgoAuthStoreOps *ops = g_store->ops;
  const ForgoAuthStoreEmailCode *found =
      ops->find_email_code(g_store, user_id, purpose);
  if (!found || found->used || found->expires_at < time(NULL))
    return -1;
  const ForgoAuthStoreEmailCode c = *found;
  /* As people type it: small letters, or with something between */
  char want[EMAIL_CODE_LEN + 1], code[EMAIL_CODE_LEN + 1] = "";
  size_t n = 0;
  for (const char *p = typed; *p; p++) {
    if (*p == ' ' || *p == '-')
      continue;
    if (n == EMAIL_CODE_LEN)
      return -1;
    code[n++] = (char)toupper((unsigned char)*p);
  }
  email_code(&c, key, want);
  if (n != EMAIL_CODE_LEN ||
      forgo_auth_util_constant_time_compare(code, want, EMAIL_CODE_LEN) != 0)
    return -1;
  return ops->use_email_code(g_store, user_id, purpose, c.nonce);
}

static void address_purpose(const char *what, const uint8_t hash[32],
                            char out[80]) {
  int n = snprintf(out, 80, "%s", what);
  for (int i = 0; i < 32; i++)
    n += snprintf(out + n, 80 - (size_t)n, "%02x", hash[i]);
}

/* What a code for a change to this address is for */
static void email_change_purpose(const uint8_t hash[32], char out[80]) {
  address_purpose("change:", hash, out);
}

/* Send a link that verifies the user's address. Returns 0, 1 if one was sent
   to this address a moment ago, whoever asked for it, or -1 if it can't be
   sent now. */
static int send_verification_email(const ForgoAuthStoreUser *u,
                                   const char *email) {
  char token[512], link[1024], purpose[80];
  char unused[EMAIL_CODE_LEN + 1];
  if (!u->has_email || !email[0] || !can_send_email())
    return -1;
  /* The code isn't for anybody: this only takes the turn */
  address_purpose("verify:", u->email_hash, purpose);
  int turn = email_code_start("mail", purpose, g_vault.verify_link, unused);
  if (turn != 0)
    return turn;
  if (forgo_auth_email_token_generate(
          u->user_id, "verify", u->email_hash, g_config.email_verification_ttl,
          g_vault.verify_link, token, sizeof(token)) == 0)
    return -1;
  snprintf(link, sizeof(link), "%s/account/email/verify?token=%s",
           g_config.issuer, token);
  return send_email(FORGO_AUTH_EMAIL_VERIFICATION, email, "Verify your email",
                    NULL, link, u);
}

/* ========================================================================= */
/*  Route Handlers                                                           */
/* ========================================================================= */

static void handle_discovery(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_OAUTH_MAX_JSON];
  forgo_auth_oauth_discovery_json(g_srv, json, sizeof(json));
  forgo_http_json(ctx, 200, json);
}

static void handle_jwks(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_OAUTH_MAX_JSON];
  forgo_auth_oauth_jwks_json(g_srv, json, sizeof(json));
  forgo_http_json(ctx, 200, json);
}

/* Per-client discovery: client-specific metadata (grant types, scopes, etc.) */
static void handle_client_discovery(ForgoHttpCtx *ctx) {
  const char *client_id = forgo_http_param(ctx, "client_id");
  if (!client_id)
    client_id = "";

  const ForgoAuthStoreClient *sc =
      g_store->ops->find_client(g_store, client_id);
  if (!sc) {
    forgo_http_json(ctx, 404, "{\"error\":\"client_not_found\"}");
    return;
  }

  int grants = sc->grant_types;
  char base[1200];
  snprintf(base, sizeof(base), "%s/oauth/%s", g_config.issuer, client_id);

  char json[FORGO_AUTH_OAUTH_MAX_JSON];
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, sizeof(json));
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_str(&w, "issuer", g_config.issuer);
  static const struct {
    const char *key, *path;
  } ENDPOINTS[] = {
      {"authorization_endpoint", "/oauth/authorize"},
      {"token_endpoint", "/oauth/token"},
      {"device_authorization_endpoint", "/oauth/device/code"},
      {"revocation_endpoint", "/oauth/revoke"},
      {"introspection_endpoint", "/oauth/introspect"},
      {"userinfo_endpoint", "/oauth/userinfo"},
  };
  char url[1300];
  for (size_t i = 0; i < sizeof(ENDPOINTS) / sizeof(ENDPOINTS[0]); i++) {
    snprintf(url, sizeof(url), "%s%s", g_config.issuer, ENDPOINTS[i].path);
    forgo_json_write_kv_str(&w, ENDPOINTS[i].key, url);
  }
  snprintf(url, sizeof(url), "%s/jwks.json", base);
  forgo_json_write_kv_str(&w, "jwks_uri", url);
  forgo_json_write_words(&w, "response_types_supported", "code");
  char words[512];
  snprintf(words, sizeof(words), "%s%s%s%s%s",
           grants & FORGO_AUTH_CONFIG_GRANT_AUTHORIZATION_CODE
               ? "authorization_code "
               : "",
           grants & FORGO_AUTH_CONFIG_GRANT_CLIENT_CREDENTIALS
               ? "client_credentials "
               : "",
           grants & FORGO_AUTH_CONFIG_GRANT_DEVICE_CODE
               ? "urn:ietf:params:oauth:grant-type:device_code "
               : "",
           grants & FORGO_AUTH_CONFIG_GRANT_TOKEN_EXCHANGE
               ? "urn:ietf:params:oauth:grant-type:token-exchange "
               : "",
           grants & (FORGO_AUTH_CONFIG_GRANT_AUTHORIZATION_CODE |
                     FORGO_AUTH_CONFIG_GRANT_DEVICE_CODE)
               ? "refresh_token"
               : "");
  forgo_json_write_words(&w, "grant_types_supported", words);
  forgo_json_write_words(&w, "scopes_supported", sc->allowed_scopes);
  forgo_json_write_words(
      &w, "token_endpoint_auth_methods_supported",
      sc->confidential ? "client_secret_basic client_secret_post" : "none");
  forgo_json_write_words(&w, "code_challenge_methods_supported", "S256");
  forgo_json_write_kv_bool(&w, "authorization_response_iss_parameter_supported",
                           1);
  forgo_json_write_words(&w, "id_token_signing_alg_values_supported", "EdDSA");
  forgo_json_write_words(&w, "subject_types_supported", "public");
  forgo_json_write_words(&w, "claims_supported", "sub preferred_username name");
  forgo_json_write_obj_close(&w);
  if (!forgo_json_writer_ok(&w)) {
    forgo_http_error(ctx, 500, "too much to describe");
    return;
  }
  forgo_http_json(ctx, 200, json);
}

/* Per-client JWKS: same as global today, forward-compatible */
static void handle_client_jwks(ForgoHttpCtx *ctx) {
  handle_jwks(ctx);
}

/* An authorization request, from the query (GET) or the form (POST). */
typedef struct {
  char client_id[128], redirect_uri[1024], scope[256], state[512], nonce[256];
  char code_challenge[128], code_challenge_method[16], response_type[16];
} AuthorizeForm;

static ForgoAuthOAuthAuthzRequest
read_authorize(ForgoHttpCtx *ctx, AuthorizeForm *f, const char *user_id,
               const char *(*get)(ForgoHttpCtx *, const char *)) {
  const struct {
    const char *name;
    char *out;
    size_t cap;
  } fields[] = {
      {"client_id", f->client_id, sizeof(f->client_id)},
      {"redirect_uri", f->redirect_uri, sizeof(f->redirect_uri)},
      {"scope", f->scope, sizeof(f->scope)},
      {"state", f->state, sizeof(f->state)},
      {"nonce", f->nonce, sizeof(f->nonce)},
      {"code_challenge", f->code_challenge, sizeof(f->code_challenge)},
      {"code_challenge_method", f->code_challenge_method,
       sizeof(f->code_challenge_method)},
      {"response_type", f->response_type, sizeof(f->response_type)},
  };
  int whole = 1;
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
    const char *v = get(ctx, fields[i].name);
    whole &= (size_t)snprintf(fields[i].out, fields[i].cap, "%s", v ? v : "") <
             fields[i].cap;
  }
  /* What was cut would be another request */
  if (!whole)
    f->client_id[0] = f->response_type[0] = '\0';
  return (ForgoAuthOAuthAuthzRequest){
      .response_type = f->response_type,
      .client_id = f->client_id,
      .redirect_uri = f->redirect_uri,
      .scope = f->scope,
      .state = f->state,
      .nonce = f->nonce,
      .code_challenge = f->code_challenge,
      .code_challenge_method = f->code_challenge_method,
      .user_id = user_id,
  };
}

/* Shown to the user, not sent to the redirect URI: it may be the wrong one. */
static void authorize_error(ForgoHttpCtx *ctx,
                            const ForgoAuthOAuthAuthzResponse *resp) {
  char text[600];
  snprintf(text, sizeof(text), "%s (%s)",
           resp->error_description[0] ? resp->error_description
                                      : "Something went wrong.",
           resp->error);
  http_status_page(ctx, 400, "This Request Can't Be Approved", text, NULL,
                   NULL);
}

static void handle_authorize_get(ForgoHttpCtx *ctx) {
  /* Check for user session -- redirect to login if not authenticated */
  const char *user_id = validate_user_session(ctx);
  if (!user_id) {
    /* Build return_to URL with all query params, URL-encoded */
    char return_to[RETURN_TO_MAX];
    if (ctx->query && ctx->query[0]) {
      if ((size_t)snprintf(return_to, sizeof(return_to), "/oauth/authorize?%s",
                           ctx->query) >= sizeof(return_to)) {
        http_status_page(ctx, 400, "This Request Can't Be Approved",
                         "It is too long.", NULL, NULL);
        return;
      }
    } else
      snprintf(return_to, sizeof(return_to), "/oauth/authorize");

    char return_to_enc[RETURN_TO_MAX * 3];
    url_encode(return_to, return_to_enc, sizeof(return_to_enc));

    char location[RETURN_TO_MAX * 3 + 64];
    snprintf(location, sizeof(location), "/login?return_to=%s", return_to_enc);
    forgo_http_redirect(ctx, location);
    return;
  }

  AuthorizeForm f;
  ForgoAuthOAuthAuthzRequest areq =
      read_authorize(ctx, &f, user_id, forgo_http_query);
  ForgoAuthOAuthAuthzResponse aresp;
  if (forgo_auth_oauth_check_authorize(g_srv, &areq, &aresp) !=
      FORGO_AUTH_OAUTH_OK) {
    authorize_error(ctx, &aresp);
    return;
  }

  /* HTML-escape all user-controlled values before interpolation */
  char esc_client_id[768], esc_scope[1536], esc_redirect[6144];
  char esc_state[3072], esc_nonce[1536];
  html_escape(f.client_id, esc_client_id, sizeof(esc_client_id));
  /* What is shown is what the form asks for: not more if a role is added */
  html_escape(aresp.scope, esc_scope, sizeof(esc_scope));
  html_escape(f.redirect_uri, esc_redirect, sizeof(esc_redirect));
  html_escape(f.state, esc_state, sizeof(esc_state));
  html_escape(f.nonce, esc_nonce, sizeof(esc_nonce));

  ForgoTplVar vars[] = {
      {"client_id", esc_client_id},
      {"scope", esc_scope},
      {"scope_shown", aresp.scope[0] ? esc_scope : "(none)"},
      {"redirect_uri", esc_redirect},
      {"state", esc_state},
      {"nonce", esc_nonce},
      {"code_challenge", f.code_challenge},
  };
  send_page(ctx, 200, asset_authorize_html, vars, 7, NULL);
}

static void handle_authorize_post(ForgoHttpCtx *ctx) {
  /* Require user session for authorization */
  const char *user_id = validate_user_session(ctx);
  if (!user_id) {
    forgo_http_redirect(ctx, "/login");
    return;
  }

  AuthorizeForm f;
  ForgoAuthOAuthAuthzRequest areq =
      read_authorize(ctx, &f, user_id, forgo_http_body);
  const char *answer = forgo_http_body(ctx, "answer");
  areq.denied = answer && strcmp(answer, "deny") == 0;
  ForgoAuthOAuthAuthzResponse aresp;
  if (forgo_auth_oauth_authorize(g_srv, &areq, &aresp) != FORGO_AUTH_OAUTH_OK) {
    authorize_error(ctx, &aresp);
    return;
  }

  forgo_auth_admin_audit_log(
      &g_admin, areq.denied ? "oauth.authorize.denied" : "oauth.authorize",
      user_id, "user", f.client_id, ctx->client_ip, "", 0);
  forgo_http_redirect(ctx, aresp.redirect_to);
}

/* An OAuth error. A client that isn't let in is told how it can prove itself
   (RFC 6749 section 5.2). */
static void oauth_error(ForgoHttpCtx *ctx, int rc, const char *json) {
  int status = rc == FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT ? 401
               : rc == FORGO_AUTH_OAUTH_ERR_INTERNAL     ? 500
                                                         : 400;
  forgo_http_respond_extra(
      ctx, status, "application/json",
      status == 401 ? "WWW-Authenticate: Basic realm=\"forgo\"\r\n" : "", json);
}

/* The client's name and secret, from the Authorization header or the form. If
   both name a client it must be the same one. */
static void read_client(ForgoHttpCtx *ctx, char *id, size_t id_cap,
                        char *secret, size_t secret_cap) {
  const char *form_id = forgo_http_body(ctx, "client_id");
  const char *form_secret = forgo_http_body(ctx, "client_secret");
  if (ctx->auth_header && strncmp(ctx->auth_header, "Basic ", 6) == 0) {
    if (parse_basic_auth(ctx->auth_header, id, id_cap, secret, secret_cap) !=
            0 ||
        (form_id && *form_id && strcmp(form_id, id) != 0))
      id[0] = secret[0] = '\0';
    return;
  }
  snprintf(id, id_cap, "%s", form_id ? form_id : "");
  snprintf(secret, secret_cap, "%s", form_secret ? form_secret : "");
}

static void handle_token(ForgoHttpCtx *ctx) {
  char grant_type[128], client_id[128], client_secret[256];
  char code[4096], redirect_uri[1024], code_verifier[256];
  char scope[1024], device_code[128], refresh_token[128];
  /* Token exchange (RFC 8693) params */
  char subject_token[4096], subject_token_type[128];
  char actor_token[4096], actor_token_type[128];
  char te_audience[1024], te_resource[1024], requested_token_type[128];

  const char *v;
  v = forgo_http_body(ctx, "grant_type");
  snprintf(grant_type, sizeof(grant_type), "%s", v ? v : "");
  v = forgo_http_body(ctx, "code");
  snprintf(code, sizeof(code), "%s", v ? v : "");
  v = forgo_http_body(ctx, "redirect_uri");
  snprintf(redirect_uri, sizeof(redirect_uri), "%s", v ? v : "");
  v = forgo_http_body(ctx, "code_verifier");
  snprintf(code_verifier, sizeof(code_verifier), "%s", v ? v : "");
  v = forgo_http_body(ctx, "scope");
  snprintf(scope, sizeof(scope), "%s", v ? v : "");
  v = forgo_http_body(ctx, "device_code");
  snprintf(device_code, sizeof(device_code), "%s", v ? v : "");
  v = forgo_http_body(ctx, "refresh_token");
  snprintf(refresh_token, sizeof(refresh_token), "%s", v ? v : "");
  v = forgo_http_body(ctx, "subject_token");
  snprintf(subject_token, sizeof(subject_token), "%s", v ? v : "");
  v = forgo_http_body(ctx, "subject_token_type");
  snprintf(subject_token_type, sizeof(subject_token_type), "%s", v ? v : "");
  v = forgo_http_body(ctx, "actor_token");
  snprintf(actor_token, sizeof(actor_token), "%s", v ? v : "");
  v = forgo_http_body(ctx, "actor_token_type");
  snprintf(actor_token_type, sizeof(actor_token_type), "%s", v ? v : "");
  v = forgo_http_body(ctx, "audience");
  snprintf(te_audience, sizeof(te_audience), "%s", v ? v : "");
  v = forgo_http_body(ctx, "resource");
  snprintf(te_resource, sizeof(te_resource), "%s", v ? v : "");
  v = forgo_http_body(ctx, "requested_token_type");
  snprintf(requested_token_type, sizeof(requested_token_type), "%s",
           v ? v : "");

  read_client(ctx, client_id, sizeof(client_id), client_secret,
              sizeof(client_secret));

  ForgoAuthOAuthTokenRequest treq = {
      .grant_type = grant_type,
      .client_id = client_id,
      .client_secret = client_secret,
      .code = code,
      .redirect_uri = redirect_uri,
      .code_verifier = code_verifier,
      .scope = scope,
      .device_code = device_code,
      .refresh_token = refresh_token,
      .subject_token = subject_token,
      .subject_token_type = subject_token_type,
      .actor_token = actor_token,
      .actor_token_type = actor_token_type,
      .audience = te_audience,
      .resource = te_resource,
      .requested_token_type = requested_token_type,
  };
  ForgoAuthOAuthTokenResponse tresp;

  int rc = forgo_auth_oauth_token(g_srv, &treq, &tresp);

  if (rc == FORGO_AUTH_OAUTH_OK) {
    char detail[128];
    snprintf(detail, sizeof(detail), "grant_type=%s", grant_type);
    forgo_auth_admin_audit_log(&g_admin, "oauth.token.granted", client_id,
                               "client", "", ctx->client_ip, detail, 0);
  }

  char json[FORGO_AUTH_OAUTH_MAX_JSON * 2];
  ForgoJsonWriter tw;
  forgo_json_writer_init(&tw, json, sizeof(json));
  if (rc == FORGO_AUTH_OAUTH_OK) {
    forgo_json_write_obj_open(&tw);
    forgo_json_write_kv_str(&tw, "access_token", tresp.access_token);
    forgo_json_write_kv_str(&tw, "token_type", tresp.token_type);
    forgo_json_write_kv_int(&tw, "expires_in", tresp.expires_in);
    forgo_json_write_kv_str(&tw, "scope", tresp.scope);
    if (tresp.refresh_token[0])
      forgo_json_write_kv_str(&tw, "refresh_token", tresp.refresh_token);
    if (tresp.id_token[0])
      forgo_json_write_kv_str(&tw, "id_token", tresp.id_token);
    if (tresp.issued_token_type[0])
      forgo_json_write_kv_str(&tw, "issued_token_type",
                              tresp.issued_token_type);
    forgo_json_write_obj_close(&tw);
    forgo_http_json(ctx, 200, json);
  } else {
    forgo_json_write_obj_open(&tw);
    forgo_json_write_kv_str(&tw, "error", tresp.error);
    forgo_json_write_kv_str(&tw, "error_description", tresp.error_description);
    forgo_json_write_obj_close(&tw);
    oauth_error(ctx, rc, json);
  }
}

static void handle_device_authorize(ForgoHttpCtx *ctx) {
  char client_id[128], client_secret[256], scope[1024];
  read_client(ctx, client_id, sizeof(client_id), client_secret,
              sizeof(client_secret));
  const char *v = forgo_http_body(ctx, "scope");
  snprintf(scope, sizeof(scope), "%s", v ? v : "");

  ForgoAuthOAuthDeviceRequest dreq = {
      .client_id = client_id,
      .client_secret = client_secret,
      .scope = scope,
  };
  ForgoAuthOAuthDeviceResponse dresp;

  int rc = forgo_auth_oauth_device_authorize(g_srv, &dreq, &dresp);

  char json[FORGO_AUTH_OAUTH_MAX_JSON];
  ForgoJsonWriter dw;
  forgo_json_writer_init(&dw, json, sizeof(json));
  forgo_json_write_obj_open(&dw);
  if (rc == FORGO_AUTH_OAUTH_OK) {
    forgo_json_write_kv_str(&dw, "device_code", dresp.device_code);
    forgo_json_write_kv_str(&dw, "user_code", dresp.user_code);
    forgo_json_write_kv_str(&dw, "verification_uri", dresp.verification_uri);
    forgo_json_write_kv_int(&dw, "expires_in", dresp.expires_in);
    forgo_json_write_kv_int(&dw, "interval", dresp.interval);
    forgo_json_write_obj_close(&dw);
    forgo_http_json(ctx, 200, json);
  } else {
    forgo_json_write_kv_str(&dw, "error", dresp.error);
    forgo_json_write_obj_close(&dw);
    oauth_error(ctx, rc, json);
  }
}

/* The user who approves must be logged in: the device gets their account. */
static const char *device_user(ForgoHttpCtx *ctx) {
  const char *user_id = validate_user_session(ctx);
  if (!user_id)
    forgo_http_redirect(ctx, "/login?return_to=%2Foauth%2Fdevice");
  return user_id;
}

static void handle_device_page(ForgoHttpCtx *ctx) {
  if (!device_user(ctx))
    return;
  if (g_dev_assets_path && serve_dev_asset(ctx, "/device") == 0)
    return;
  forgo_http_respond(ctx, 200, "text/html; charset=utf-8",
                     (const char *)asset_device_html);
}

/* First the code, then a page that says what is asking and for what, then the
   answer (RFC 8628 section 5.4). */
static void handle_device_approve(ForgoHttpCtx *ctx) {
  const char *user_id = device_user(ctx);
  if (!user_id)
    return;

  char user_code[16];
  const char *v = forgo_http_body(ctx, "user_code");
  snprintf(user_code, sizeof(user_code), "%s", v ? v : "");
  const char *answer = forgo_http_body(ctx, "answer");
  const char *shown = forgo_http_body(ctx, "scope");

  const ForgoAuthStoreDeviceCode *d =
      g_store->ops->find_device_by_user_code(g_store, user_code);
  int open = d && d->authorized == 0 && time(NULL) <= d->expires_at;
  char client_id[FORGO_AUTH_STORE_MAX_ID] = "";
  if (open)
    snprintf(client_id, sizeof(client_id), "%s", d->client_id);

  if (open && (!answer || !*answer)) {
    char esc_client[768], esc_scope[1536], esc_code[96];
    char scope[FORGO_AUTH_OAUTH_MAX_SCOPE];
    if (forgo_auth_oauth_user_scope(g_srv, client_id, user_id, d->scope, scope,
                                    sizeof(scope)) != FORGO_AUTH_OAUTH_OK) {
      http_status_page(ctx, 403, "No Access",
                       "Your account has no access to this application.", "/",
                       "Back to account");
      return;
    }
    html_escape(client_id, esc_client, sizeof(esc_client));
    html_escape(scope, esc_scope, sizeof(esc_scope));
    html_escape(user_code, esc_code, sizeof(esc_code));
    ForgoTplVar vars[] = {
        {"client_id", esc_client},
        {"scope", esc_scope},
        {"scope_shown", scope[0] ? esc_scope : "(none)"},
        {"user_code", esc_code},
    };
    send_page(ctx, 200, asset_device_confirm_html, vars, 4, NULL);
    return;
  }

  if (open && strcmp(answer, "approve") == 0 &&
      forgo_auth_oauth_device_approve(g_srv, user_code, user_id,
                                      shown ? shown : "") ==
          FORGO_AUTH_OAUTH_OK) {
    forgo_auth_admin_audit_log(&g_admin, "oauth.device.approved", user_id,
                               "user", client_id, ctx->client_ip, "", 0);
    if (g_dev_assets_path && serve_dev_asset(ctx, "/device/ok") == 0)
      return;
    forgo_http_respond(ctx, 200, "text/html; charset=utf-8",
                       (const char *)asset_device_ok_html);
    return;
  }
  if (open && strcmp(answer, "deny") == 0 &&
      g_store->ops->deny_device_code(g_store, user_code) == 0) {
    forgo_auth_admin_audit_log(&g_admin, "oauth.device.denied", user_id, "user",
                               client_id, ctx->client_ip, "", 0);
    http_status_page(ctx, 200, "Device Denied",
                     "The device was not given access to your account.", "/",
                     "Back to account");
    return;
  }

  if (g_dev_assets_path && serve_dev_asset(ctx, "/device/err") == 0)
    return;
  forgo_http_respond(ctx, 200, "text/html; charset=utf-8",
                     (const char *)asset_device_err_html);
}

/* ========================================================================= */
/*  Token Revocation & Introspection (RFC 7009 / RFC 7662)                   */
/* ========================================================================= */

static void handle_revoke(ForgoHttpCtx *ctx) {
  char token[FORGO_AUTH_OAUTH_MAX_TOKEN], token_type_hint[32];
  const char *v;
  v = forgo_http_body(ctx, "token");
  snprintf(token, sizeof(token), "%s", v ? v : "");
  v = forgo_http_body(ctx, "token_type_hint");
  snprintf(token_type_hint, sizeof(token_type_hint), "%s", v ? v : "");

  char client_id[128], client_secret[256];
  read_client(ctx, client_id, sizeof(client_id), client_secret,
              sizeof(client_secret));
  int rc = forgo_auth_oauth_revoke(g_srv, token,
                                   token_type_hint[0] ? token_type_hint : NULL,
                                   client_id, client_secret);
  if (rc == FORGO_AUTH_OAUTH_ERR_INVALID_CLIENT) {
    oauth_error(ctx, rc, "{\"error\":\"invalid_client\"}");
    return;
  }
  if (rc != FORGO_AUTH_OAUTH_OK) {
    forgo_http_json(ctx, 503, "{\"error\":\"server_error\"}");
    return;
  }
  forgo_auth_admin_audit_log(&g_admin, "oauth.token.revoked", client_id,
                             "client", "", ctx->client_ip, "", 0);
  /* RFC 7009: an unknown token isn't an error */
  forgo_http_json(ctx, 200, "{}");
}

static void handle_introspect(ForgoHttpCtx *ctx) {
  char token[FORGO_AUTH_OAUTH_MAX_TOKEN];
  const char *v = forgo_http_body(ctx, "token");
  snprintf(token, sizeof(token), "%s", v ? v : "");

  char json[FORGO_AUTH_OAUTH_MAX_JSON];
  int n = forgo_auth_oauth_introspect(g_srv, token, json, sizeof(json));
  if (n <= 0) {
    forgo_http_json(ctx, 200, "{\"active\":false}");
  } else {
    forgo_http_json(ctx, 200, json);
  }
}

/* ========================================================================= */
/*  Admin Route Handlers                                                     */
/* ========================================================================= */

/* Check if the request has a valid admin session cookie.
   Returns 1 if valid admin session, 0 otherwise. */
static int has_admin_session(ForgoHttpCtx *ctx) {
  char session[256];
  return (forgo_http_cookie(ctx, "forgo_admin", session, sizeof(session)) ==
              0 &&
          verify_session_cookie(session) != 0);
}

/* Individual admin HTML route handlers */
static void handle_admin_sse(ForgoHttpCtx *ctx); /* forward decl */
static void sse_check_sessions(void);

/* Verify admin bearer token, with grace period for old token after rotation */
static int verify_admin_bearer(const char *token) {
  if (forgo_auth_admin_verify_token(&g_admin, token) == 0)
    return 0;
  /* Check old admin token during grace period */
  if (g_old_admin_token[0] && time(NULL) < g_old_admin_token_expires) {
    size_t tlen = strlen(token);
    size_t olen = strlen(g_old_admin_token);
    if (tlen == olen &&
        forgo_crypto_constant_time_cmp(token, g_old_admin_token, tlen) == 0)
      return 0;
  }
  return -1;
}

static void handle_admin_login_post(ForgoHttpCtx *ctx) {
  char token[256];
  const char *v = forgo_http_body(ctx, "token");
  snprintf(token, sizeof(token), "%s", v ? v : "");
  if (verify_admin_bearer(token) == 0) {
    forgo_auth_admin_audit_log(&g_admin, "admin.login", "admin", "admin", "",
                               ctx->client_ip, "", 0);
    char cookie_val[256];
    create_session_cookie(cookie_val, sizeof(cookie_val));
    char extra[512];
    snprintf(extra, sizeof(extra),
             "Set-Cookie: forgo_admin=%s; HttpOnly; SameSite=Strict; "
             "Path=/admin; Max-Age=%d%s\r\n"
             "Location: /admin/\r\n",
             cookie_val, SESSION_TTL_ADMIN, secure_flag());
    forgo_http_respond_extra(ctx, 302, "text/html; charset=utf-8", extra, "");
  } else {
    forgo_auth_admin_audit_log(&g_admin, "admin.login.failed", "", "admin", "",
                               ctx->client_ip, "", 1);
    /* Serve login page again on failure */
    forgo_http_respond(ctx, 200, "text/html; charset=utf-8",
                       (const char *)asset_login_html);
  }
}

static void handle_admin_logout_post(ForgoHttpCtx *ctx) {
  char session[256];
  if (forgo_http_cookie(ctx, "forgo_admin", session, sizeof(session)) == 0) {
    time_t expiry = verify_session_cookie(session);
    if (expiry) {
      char id[48];
      session_revocation_id(session, id);
      if (g_store->ops->add_revoked_token(g_store, id, expiry) != 0 &&
          g_store->ops->is_token_revoked(g_store, id) != 1) {
        forgo_http_respond(ctx, 503, "text/plain",
                           "Not logged out. Please try again.");
        return;
      }
      sse_check_sessions();
      forgo_auth_admin_audit_log(&g_admin, "admin.logout", "admin", "admin", "",
                                 ctx->client_ip, "", 0);
    }
  }
  char extra[512];
  snprintf(extra, sizeof(extra),
           "Set-Cookie: forgo_admin=; HttpOnly; SameSite=Strict; "
           "Path=/admin; Max-Age=0%s\r\n"
           "Location: /admin/\r\n",
           secure_flag());
  forgo_http_respond_extra(ctx, 302, "text/html; charset=utf-8", extra, "");
}

static void handle_admin_login_get(ForgoHttpCtx *ctx) {
  if (g_dev_assets_path && serve_dev_asset(ctx, "/admin/login") == 0)
    ;
  else
    forgo_http_respond(ctx, 200, "text/html; charset=utf-8",
                       (const char *)asset_login_html);
}

static void handle_admin_events(ForgoHttpCtx *ctx) {
  if (!has_admin_session(ctx)) {
    char token[256];
    if (parse_bearer_token(ctx->auth_header ? ctx->auth_header : "", token,
                           sizeof(token)) != 0 ||
        verify_admin_bearer(token) != 0) {
      forgo_http_error(ctx, 401, "unauthorized");
      return;
    }
  }
  handle_admin_sse(ctx);
}

static void handle_admin_page(ForgoHttpCtx *ctx) {
  if (has_admin_session(ctx)) {
    if (serve_static_asset(ctx, "/admin/") != 0)
      forgo_http_respond(ctx, 200, "text/html; charset=utf-8",
                         (const char *)asset_admin_html);
  } else {
    const char *uid = validate_user_session_any(ctx);
    if (uid) {
      const ForgoAuthStoreUser *u = g_store->ops->find_user(g_store, uid);
      char esc_uname[128];
      html_escape(u ? u->username : "unknown", esc_uname, sizeof(esc_uname));
      ForgoTplVar vars[] = {{"username", esc_uname}};
      send_page(ctx, 403, asset_admin_403_html, vars, 1, NULL);
    } else {
      if (serve_static_asset(ctx, "/admin/login") != 0)
        forgo_http_respond(ctx, 200, "text/html; charset=utf-8",
                           (const char *)asset_login_html);
    }
  }
}


/* ========================================================================= */
/*  User Login / Session Helpers                                             */
/* ========================================================================= */

#define USER_SESSION_COOKIE "forgo_sid"

/* The store has only a hash of the cookie, so that a copy of it, or the list of
   sessions that admins see, isn't a way in. */
static void session_key(const char *cookie, char *out, size_t cap) {
  uint8_t hash[32];
  forgo_crypto_sha256(cookie, strlen(cookie), hash);
  forgo_base64url_encode(hash, sizeof(hash), out, cap);
}

/* The key of the session the request belongs to, if it says so. 0, or -1 */
static int request_session(ForgoHttpCtx *ctx, char *out, size_t cap) {
  char cookie[128];
  if (forgo_http_cookie(ctx, USER_SESSION_COOKIE, cookie, sizeof(cookie)) != 0)
    return -1;
  session_key(cookie, out, cap);
  return 0;
}

/* Validate a user session cookie. Returns user_id or NULL.
   Accepts ACTIVE users only (backwards compatible, used for OAuth authorize). */
static const char *validate_user_session(ForgoHttpCtx *ctx) {
  /* Allow ACTIVE and SETUP_REQUIRED users to complete OAuth flows.
     SETUP_REQUIRED means email is verified but TOTP not yet enrolled —
     this should not block authorization. */
  return validate_user_session_any(ctx);
}

/* Validate session, accept any non-PENDING, non-DISABLED status.
   Used for self-service endpoints (/account, email verify, TOTP setup). */
static const char *validate_user_session_any(ForgoHttpCtx *ctx) {
  char sid[128];
  if (request_session(ctx, sid, sizeof(sid)) != 0)
    return NULL;

  const ForgoAuthStoreUserSession *sess =
      g_store->ops->find_user_session(g_store, sid);
  if (!sess || sess->expires_at < time(NULL))
    return NULL;

  const ForgoAuthStoreUser *user =
      g_store->ops->find_user(g_store, sess->user_id);
  if (!user)
    return NULL;

  /* Allow: ACTIVE, EMAIL_UNVERIFIED, SETUP_REQUIRED */
  if (user->status == FORGO_AUTH_STORE_USER_PENDING ||
      user->status == FORGO_AUTH_STORE_USER_DISABLED)
    return NULL;

  /* A copy: callers look up sessions again */
  static char user_id[FORGO_AUTH_STORE_MAX_ID];
  snprintf(user_id, sizeof(user_id), "%s", sess->user_id);
  return user_id;
}

/* The name somebody typed, for the log, if it can be one at all: what else is
   typed there may be a password, or meant for whoever reads the log. */
static const char *typed_name(const char *username) {
  char reason[128];
  return forgo_auth_util_validate_username(username, reason, sizeof(reason)) ==
                 0
             ? username
             : "(not a username)";
}

/* An authenticator's codes have 6 digits, so who guesses is locked out. But
   anyone can guess at anyone's login, and must not lock the user out by it:

   - A browser that the user logged in with before is told by a cookie, and only
     its own failures count for it.
   - For others, failures count for their network, and for all of them together.
   - Codes sent by email and recovery codes are too long to guess, and always
     work.

   The locks grow, see count_login_failure() in the store. In the long run that
   leaves about 20 guesses a day at each user. */
#define KNOWN_BROWSER_COOKIE "forgo_browser"
#define KNOWN_BROWSER_SEC (365 * 86400)
#define KNOWN_BROWSER_USERS 4 /* who share it */
#define LOGIN_PLACES 2
#define TOO_MANY_FAILURES                                                      \
  "Too many failed attempts. Please try again later, or log in with a code "   \
  "sent by email, or a recovery code."

typedef struct {
  char name[64];
  int max; /* failures until it is locked */
} LoginPlace;

/* The cookie is an ID, and for each user who logged in with it a MAC of it that
   is good for nobody else: "ID.MAC.MAC" */
static void browser_mac(const char *id, const char *user_id, char out[48]) {
  char text[256];
  uint8_t mac[32];
  int n = snprintf(text, sizeof(text), "%s:%s", id, user_id);
  forgo_crypto_hmac_sha256(g_vault.known_browser, 32, (const uint8_t *)text,
                           (size_t)n, mac);
  forgo_base64url_encode(mac, sizeof(mac), out, 48);
}

/* The parts of the cookie: the ID, and the MACs that follow. Returns how many of
   those, or -1 without an ID. */
static int read_browser(ForgoHttpCtx *ctx, char id[24],
                        char macs[KNOWN_BROWSER_USERS][48]) {
  char cookie[256];
  if (forgo_http_cookie(ctx, KNOWN_BROWSER_COOKIE, cookie, sizeof(cookie)) != 0)
    return -1;
  size_t len = strcspn(cookie, ".");
  if (len == 0 || len >= 24)
    return -1;
  snprintf(id, 24, "%.*s", (int)len, cookie);
  int n = 0;
  for (const char *p = cookie + len; *p == '.' && n < KNOWN_BROWSER_USERS;) {
    len = strcspn(++p, ".");
    if (len < 48)
      snprintf(macs[n++], 48, "%.*s", (int)len, p);
    p += len;
  }
  return n;
}

/* The ID of a browser that the user logged in with, or -1 */
static int known_browser(ForgoHttpCtx *ctx, const char *user_id, char id[24]) {
  char macs[KNOWN_BROWSER_USERS][48], mac[48];
  int n = read_browser(ctx, id, macs);
  if (n <= 0)
    return -1;
  browser_mac(id, user_id, mac);
  for (int i = 0; i < n; i++)
    if (strlen(macs[i]) == strlen(mac) &&
        forgo_crypto_constant_time_cmp(macs[i], mac, strlen(mac)) == 0)
      return 0;
  return -1;
}

/* Where a login comes from. Returns how many places count for it. */
static int login_places(ForgoHttpCtx *ctx, const char *user_id,
                        LoginPlace places[LOGIN_PLACES]) {
  char id[24], network[INET6_ADDRSTRLEN];
  if (known_browser(ctx, user_id, id) == 0) {
    snprintf(places[0].name, sizeof(places[0].name), "browser:%s", id);
    places[0].max = 5;
    return 1;
  }
  network_of(ctx->client_ip, network);
  snprintf(places[0].name, sizeof(places[0].name), "net:%s", network);
  places[0].max = 5;
  snprintf(places[1].name, sizeof(places[1].name), "others");
  places[1].max = 20;
  return 2;
}

/* If that can't be known, it is */
static int login_is_locked(ForgoHttpCtx *ctx, const char *user_id) {
  LoginPlace places[LOGIN_PLACES];
  int n = login_places(ctx, user_id, places);
  for (int i = 0; i < n; i++)
    if (g_store->ops->is_login_locked(g_store, user_id, places[i].name,
                                      time(NULL)) != 0)
      return 1;
  return 0;
}

static void login_failed(ForgoHttpCtx *ctx, const char *user_id) {
  LoginPlace places[LOGIN_PLACES];
  int n = login_places(ctx, user_id, places);
  for (int i = 0; i < n; i++)
    if (g_store->ops->count_login_failure(g_store, user_id, places[i].name,
                                          places[i].max, time(NULL)) != 0)
      fprintf(stderr, "forgo-auth-server: failed login of %s was not counted\n",
              user_id);
}

/* The count of all others goes on: it isn't this user's doing */
static void login_succeeded(ForgoHttpCtx *ctx, const char *user_id) {
  LoginPlace places[LOGIN_PLACES];
  login_places(ctx, user_id, places);
  g_store->ops->clear_login_failures(g_store, user_id, places[0].name);
}

/* The header lines that log a browser in, and let it be known next time */
static void session_cookies(ForgoHttpCtx *ctx, const char *user_id,
                            const char *session_id, int ttl, char *out,
                            size_t cap) {
  char id[24], mac[48], macs[KNOWN_BROWSER_USERS][48], all[256];
  uint8_t bytes[16];
  int n = snprintf(out, cap,
                   "Set-Cookie: %s=%s; HttpOnly; SameSite=Lax; Path=/; "
                   "Max-Age=%d%s\r\n",
                   USER_SESSION_COOKIE, session_id, ttl, secure_flag());
  int others = read_browser(ctx, id, macs);
  if (others < 0 || strlen(id) != 22) {
    others = 0;
    if (forgo_crypto_random_bytes(bytes, sizeof(bytes)) != 0 ||
        forgo_base64url_encode(bytes, sizeof(bytes), id, sizeof(id)) == 0)
      return;
  }
  /* This user first. The one who has been away longest falls out. */
  browser_mac(id, user_id, mac);
  int len = snprintf(all, sizeof(all), "%s.%s", id, mac);
  for (int i = 0, kept = 1; i < others && kept < KNOWN_BROWSER_USERS; i++) {
    if (strcmp(macs[i], mac) == 0 ||
        strspn(macs[i], "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                        "0123456789-_") != strlen(macs[i]))
      continue;
    len += snprintf(all + len, sizeof(all) - (size_t)len, ".%s", macs[i]);
    kept++;
  }
  snprintf(out + n, cap - (size_t)n,
           "Set-Cookie: %s=%s; HttpOnly; SameSite=Lax; Path=/login; "
           "Max-Age=%d%s\r\n",
           KNOWN_BROWSER_COOKIE, all, KNOWN_BROWSER_SEC, secure_flag());
}

static void redirect_with_session(ForgoHttpCtx *ctx, const char *user_id,
                                  const char *session_id, int ttl,
                                  const char *location) {
  char cookies[1024];
  session_cookies(ctx, user_id, session_id, ttl, cookies, sizeof(cookies));
  forgo_http_redirect_extra(ctx, location, cookies);
}

/* Create a user session in the store. session_id_out is for the cookie. */
static int create_user_session(const char *user_id, const char *auth_method,
                               const char *ip, const char *user_agent,
                               char *session_id_out, size_t cap) {
  return create_user_session_ttl(user_id, auth_method,
                                 g_config.user_session_ttl, ip, user_agent,
                                 session_id_out, cap);
}

static int create_user_session_ttl(const char *user_id, const char *auth_method,
                                   int ttl, const char *ip,
                                   const char *user_agent, char *session_id_out,
                                   size_t cap) {
  ForgoAuthStoreUserSession sess = {0};
  uint8_t sid_bytes[32];
  if (forgo_crypto_random_bytes(sid_bytes, sizeof(sid_bytes)) != 0)
    return -1;
  forgo_base64url_encode(sid_bytes, sizeof(sid_bytes), session_id_out, cap);
  session_key(session_id_out, sess.session_id, sizeof(sess.session_id));

  snprintf(sess.user_id, sizeof(sess.user_id), "%s", user_id);
  snprintf(sess.auth_method, sizeof(sess.auth_method), "%s", auth_method);
  snprintf(sess.ip, sizeof(sess.ip), "%s", ip ? ip : "");
  snprintf(sess.user_agent, sizeof(sess.user_agent), "%s",
           user_agent ? user_agent : "");
  forgo_auth_util_clean_text(sess.user_agent);
  sess.created_at = time(NULL);
  sess.expires_at = time(NULL) + ttl;

  if (g_store->ops->add_user_session(g_store, &sess) != 0)
    return -1;

  sse_buffer_session(sess.session_id, user_id, 0);
  g_sse_gen_sessions++;
  return 0;
}

/* ========================================================================= */
/*  User Login Handler                                                       */
/* ========================================================================= */

static void handle_login_get(ForgoHttpCtx *ctx) {
  char return_to[RETURN_TO_MAX], hint[128];
  const char *v;
  /* It must be a safe relative path */
  sanitize_redirect_url(forgo_http_query(ctx, "return_to"), return_to,
                        sizeof(return_to));
  v = forgo_http_query(ctx, "hint");
  snprintf(hint, sizeof(hint), "%s", v ? v : "");

  /* If hint is a username, skip step 1 and go directly to step 2.
     We synthesize a body string in a temporary ctx copy for handle_login_post. */
  if (hint[0]) {
    const ForgoAuthStoreUser *u =
        g_store->ops->find_user_by_username(g_store, hint);
    if (u) {
      char synth_body[8192];
      char enc_return_to[RETURN_TO_MAX * 3];
      url_encode(return_to, enc_return_to, sizeof(enc_return_to));
      snprintf(synth_body, sizeof(synth_body), "username=%s&return_to=%s", hint,
               enc_return_to);
      /* Build a temporary ctx with the synthetic body */
      ForgoHttpCtx tmp = *ctx;
      tmp.body = synth_body;
      tmp.body_arena_used = 0; /* reset arena so forgo_http_body re-parses */
      handle_login_post(&tmp);
      /* Propagate response state back */
      ctx->keep_open = tmp.keep_open;
      ctx->responded = tmp.responded;
      return;
    }
  }

  char esc_return_to[RETURN_TO_MAX * 6];
  html_escape(return_to, esc_return_to, sizeof(esc_return_to));
  ForgoTplVar vars[] = {{"return_to", esc_return_to}, {"error", NULL}};
  send_page(ctx, 200, asset_user_login_html, vars, 2, NULL);
}

/* Render step-2 error page (back to username entry) */
static void login_error(ForgoHttpCtx *ctx, const char *return_to,
                        const char *msg) {
  char err[512];
  snprintf(err, sizeof(err),
           "<p class=\"text-center\" style=\"color:#c00;margin-top:16px\">"
           "%s</p>",
           msg);
  char esc_return_to[RETURN_TO_MAX * 6];
  html_escape(return_to, esc_return_to, sizeof(esc_return_to));
  ForgoTplVar vars[] = {{"return_to", esc_return_to}, {"error", err}};
  send_page(ctx, 200, asset_user_login_html, vars, 2, NULL);
}

/* Send an email OTP and show the code entry form, or for the script of the
   login page just say so */
static void login_send_email_otp(ForgoHttpCtx *ctx,
                                 const ForgoAuthStoreUser *user,
                                 const char *username, const char *return_to,
                                 int send_only) {
  char otp[EMAIL_CODE_LEN + 1];
  char email[256];
  forgo_auth_vault_get_email(&g_vault, user, email);
  int start =
      email[0] && can_send_email()
          ? email_code_start(user->user_id, "login", g_vault.login_code, otp)
          : -1;
  int sent = start == 1 || (start == 0 && send_email(FORGO_AUTH_EMAIL_OTP,
                                                     email, "Your sign-in code",
                                                     otp, NULL, user) == 0);

  if (!sent) {
    if (send_only)
      forgo_http_json(ctx, 503, "{\"error\":\"not sent\"}");
    else
      login_error(ctx, return_to,
                  "The email with your code can't be sent at the moment. "
                  "Please try again in a minute.");
    return;
  }
  if (send_only) {
    forgo_http_json(ctx, 200, "{\"ok\":true}");
    return;
  }

  char esc_username[128], esc_return_to[RETURN_TO_MAX * 6];
  html_escape(username, esc_username, sizeof(esc_username));
  html_escape(return_to, esc_return_to, sizeof(esc_return_to));

  ForgoTplVar vars[] = {
      {"username", esc_username},
      {"return_to", esc_return_to},
  };
  send_page(ctx, 200, asset_login_email_html, vars, 2, NULL);
}

/* Check if user has already submitted an appeal */
static int has_existing_appeal(const char *username) {
  if (!g_store->ops->list_audit_events)
    return 0;
  ForgoAuthStoreAuditFilter f = {
      .event_prefix = "user.appeal", .since = 0, .severity = -1};
  ForgoAuthStoreAuditEvent events[50];
  int count = g_store->ops->list_audit_events(g_store, &f, events, 50);
  for (int i = 0; i < count; i++) {
    if (strcmp(events[i].actor_id, username) == 0)
      return 1;
  }
  return 0;
}

static void disabled_page_done(ForgoHttpCtx *ctx, const char *msg) {
  ForgoTplVar vars[] = {{"message", msg}};
  send_page(ctx, 200, asset_disabled_done_html, vars, 1, NULL);
}

/* Sanitize user message: collapse whitespace, strip control chars, cap length */
static void sanitize_appeal_message(char *msg, size_t cap) {
  char buf[256];
  size_t j = 0;
  int prev_space = 0;
  for (size_t i = 0; msg[i] && j < sizeof(buf) - 1 && j < cap - 1; i++) {
    unsigned char c = (unsigned char)msg[i];
    if (c < 0x20 || c == 0x7f) {
      /* Replace control chars (incl. newlines) with space */
      if (!prev_space && j > 0) {
        buf[j++] = ' ';
        prev_space = 1;
      }
      continue;
    }
    /* Strip HTML-sensitive characters */
    if (c == '<' || c == '>' || c == '&')
      continue;
    buf[j++] = (char)c;
    prev_space = (c == ' ');
  }
  /* Trim trailing space */
  while (j > 0 && buf[j - 1] == ' ')
    j--;
  buf[j] = '\0';
  memcpy(msg, buf, j + 1);
}

static void handle_disabled_get(ForgoHttpCtx *ctx) {
  char username[64];
  const char *v = forgo_http_query(ctx, "user");
  snprintf(username, sizeof(username), "%s", v ? v : "");

  const ForgoAuthStoreUser *user =
      g_store->ops->find_user_by_username(g_store, username);
  if (!user || user->status != FORGO_AUTH_STORE_USER_DISABLED) {
    forgo_http_redirect(ctx, "/login");
    return;
  }

  if (has_existing_appeal(username)) {
    disabled_page_done(ctx, "You have already submitted an appeal. An "
                            "administrator will review it.");
    return;
  }

  char esc_username[128];
  html_escape(username, esc_username, sizeof(esc_username));
  ForgoTplVar vars[] = {{"username", esc_username}};
  send_page(ctx, 200, asset_disabled_html, vars, 1, NULL);
}

static void handle_disabled_post(ForgoHttpCtx *ctx) {
  char username[64], message[256];
  const char *v;
  v = forgo_http_body(ctx, "username");
  snprintf(username, sizeof(username), "%s", v ? v : "");
  v = forgo_http_body(ctx, "message");
  snprintf(message, sizeof(message), "%s", v ? v : "");

  const ForgoAuthStoreUser *user =
      g_store->ops->find_user_by_username(g_store, username);
  if (!user || user->status != FORGO_AUTH_STORE_USER_DISABLED) {
    forgo_http_redirect(ctx, "/login");
    return;
  }

  /* Prevent duplicate appeals */
  if (has_existing_appeal(username)) {
    disabled_page_done(ctx, "You have already submitted an appeal. An "
                            "administrator will review it.");
    return;
  }

  /* Sanitize and validate */
  sanitize_appeal_message(message, sizeof(message));
  if (!message[0]) {
    /* Empty after sanitization -- re-show form */
    char esc_username[128];
    html_escape(username, esc_username, sizeof(esc_username));
    ForgoTplVar vars[] = {{"username", esc_username}};
    send_page(ctx, 200, asset_disabled_html, vars, 1, NULL);
    return;
  }

  /* Truncate to 200 chars */
  if (strlen(message) > 200)
    message[200] = '\0';

  char detail[256];
  snprintf(detail, sizeof(detail), "message=%s", message);
  forgo_auth_admin_audit_log(&g_admin, "user.appeal", username, "user",
                             user->user_id, ctx->client_ip, detail, 0);

  disabled_page_done(
      ctx, "Your appeal has been submitted. An administrator will review it.");
}

static void handle_login_post(ForgoHttpCtx *ctx) {
  char username[64], totp_code[16], code[32];
  char return_to[RETURN_TO_MAX];
  const char *v;
  v = forgo_http_body(ctx, "username");
  snprintf(username, sizeof(username), "%s", v ? v : "");
  if (!username[0]) {
    v = forgo_http_body(ctx, "_u");
    snprintf(username, sizeof(username), "%s", v ? v : "");
  }
  v = forgo_http_body(ctx, "totp_code");
  snprintf(totp_code, sizeof(totp_code), "%s", v ? v : "");
  v = forgo_http_body(ctx, "email_code");
  snprintf(code, sizeof(code), "%s", v ? v : "");
  v = forgo_http_body(ctx, "return_to");
  if (!v || !*v)
    v = forgo_http_body(ctx, "_r");
  /* It must be a safe relative path */
  sanitize_redirect_url(v, return_to, sizeof(return_to));

  /* Redirect @admin to the admin login page */
  if (strcmp(username, "admin") == 0) {
    forgo_http_redirect(ctx, "/admin/login");
    return;
  }

  /* Look up user */
  const ForgoAuthStoreUser *user =
      g_store->ops->find_user_by_username(g_store, username);
  if (!user || user->status == FORGO_AUTH_STORE_USER_PENDING ||
      user->status == FORGO_AUTH_STORE_USER_DISABLED) {
    {
      const char *reason = !user ? "user_not_found"
                           : user->status == FORGO_AUTH_STORE_USER_DISABLED
                               ? "disabled"
                               : "pending";
      char detail[256];
      snprintf(detail, sizeof(detail), "reason=%s ua=%.180s", reason,
               ctx->user_agent);
      forgo_auth_admin_audit_log(
          &g_admin, "user.login.failed", typed_name(username), "user",
          user ? user->user_id : "", ctx->client_ip, detail, 1);
    }
    /* The same for a user who doesn't exist, is pending or disabled. That one
       exists can be told all the same: /username/check says so. Users who know
       they are disabled can navigate to
       /disabled?user=X directly to submit an appeal. */
    login_error(ctx, return_to, "Unable to sign in with this username.");
    return;
  }

  /* A copy, as what follows changes the stored user */
  const ForgoAuthStoreUser user_copy = *user;
  user = &user_copy;

  /* -- Branch 1: email OTP code submitted -- */
  if (code[0]) {
    if (email_code_check(user->user_id, "login", g_vault.login_code, code) !=
        0) {
      {
        char detail[256];
        snprintf(detail, sizeof(detail), "reason=bad_email_otp ua=%.180s",
                 ctx->user_agent);
        forgo_auth_admin_audit_log(&g_admin, "user.login.failed",
                                   typed_name(username), "user", "",
                                   ctx->client_ip, detail, 1);
      }
      login_error(ctx, return_to, "Invalid or expired code. Please try again.");
      return;
    }
    login_succeeded(ctx, user->user_id);

    /* Email OTP valid -- restricted session (15 min) */
    char session_id[64];
    int ttl = user->totp_secret_enc_len > 0 ? g_config.user_session_ttl : 900;
    const char *method = "email_otp";
    if (create_user_session_ttl(user->user_id, method, ttl, ctx->client_ip,
                                ctx->user_agent, session_id,
                                sizeof(session_id)) != 0) {
      forgo_http_respond(ctx, 500, "text/plain", "Internal Server Error");
      return;
    }
    {
      char detail[256];
      snprintf(detail, sizeof(detail), "method=email_otp ua=%.180s",
               ctx->user_agent);
      forgo_auth_admin_audit_log(&g_admin, "user.login.success", user->user_id,
                                 "user", "", ctx->client_ip, detail, 0);
    }
    if (user->totp_secret_enc_len == 0 && !return_to[0]) {
      redirect_with_session(ctx, user->user_id, session_id, ttl,
                            "/account/totp/setup");
    } else if (user->totp_secret_enc_len == 0 && return_to[0]) {
      /* TOTP not set up but OAuth flow pending — pass return_to through setup */
      char setup_url[RETURN_TO_MAX * 3 + 64];
      char enc_ret[RETURN_TO_MAX * 3];
      url_encode(return_to, enc_ret, sizeof(enc_ret));
      snprintf(setup_url, sizeof(setup_url), "/account/totp/setup?return_to=%s",
               enc_ret);
      redirect_with_session(ctx, user->user_id, session_id, ttl, setup_url);
    } else {
      const char *dest = return_to[0] ? return_to : "/";
      redirect_with_session(ctx, user->user_id, session_id, ttl, dest);
    }
    return;
  }

  /* -- Branch 2: TOTP code submitted -- */
  if (totp_code[0]) {
    if (login_is_locked(ctx, user->user_id)) {
      login_error(ctx, return_to, TOO_MANY_FAILURES);
      return;
    }
    if (user->totp_secret_enc_len == 0) {
      login_error(ctx, return_to, "Authenticator not set up for this account.");
      return;
    }
    uint8_t totp_secret[FORGO_AUTH_VAULT_TOTP_MAX];
    size_t totp_len;
    if (forgo_auth_vault_get_totp(&g_vault, user, totp_secret, &totp_len) !=
        0) {
      {
        char detail[256];
        snprintf(detail, sizeof(detail), "reason=totp_decrypt ua=%.180s",
                 ctx->user_agent);
        forgo_auth_admin_audit_log(&g_admin, "user.login.failed",
                                   typed_name(username), "user", "",
                                   ctx->client_ip, detail, 1);
      }
      login_error(ctx, return_to, "Invalid authenticator code.");
      return;
    }
    uint64_t matched_step = 0;
    if (forgo_crypto_totp_verify(totp_secret, totp_len, (uint64_t)time(NULL), 1,
                                 totp_code, user->totp_last_step,
                                 &matched_step) != 0) {
      forgo_crypto_wipe(totp_secret, sizeof(totp_secret));
      {
        char detail[256];
        snprintf(detail, sizeof(detail), "%s ua=%.180s",
                 (user->totp_last_step > 0) ? "reason=totp_reused"
                                            : "reason=bad_totp",
                 ctx->user_agent);
        forgo_auth_admin_audit_log(&g_admin, "user.login.failed",
                                   typed_name(username), "user", "",
                                   ctx->client_ip, detail, 1);
      }
      const char *msg = (user->totp_last_step > 0 &&
                         (uint64_t)time(NULL) / 30 <= user->totp_last_step)
                            ? "This code has already been used. "
                              "Please wait for a new code and try again."
                            : "Invalid authenticator code.";
      login_failed(ctx, user->user_id);
      login_error(ctx, return_to, msg);
      return;
    }
    forgo_crypto_wipe(totp_secret, sizeof(totp_secret));
    /* Takes the code's time step. Fails if another request just did. */
    if (g_store->ops->use_totp_step(g_store, user->user_id, matched_step) !=
        0) {
      login_error(ctx, return_to,
                  "This code has already been used. "
                  "Please wait for a new code and try again.");
      return;
    }

    login_succeeded(ctx, user->user_id);

    /* TOTP valid -- full session */
    char session_id[64];
    if (create_user_session(user->user_id, "totp", ctx->client_ip,
                            ctx->user_agent, session_id,
                            sizeof(session_id)) != 0) {
      forgo_http_respond(ctx, 500, "text/plain", "Internal Server Error");
      return;
    }
    {
      char detail[256];
      snprintf(detail, sizeof(detail), "method=totp ua=%.180s",
               ctx->user_agent);
      forgo_auth_admin_audit_log(&g_admin, "user.login.success", user->user_id,
                                 "user", "", ctx->client_ip, detail, 0);
    }
    const char *dest = return_to[0] ? return_to : "/";
    redirect_with_session(ctx, user->user_id, session_id,
                          g_config.user_session_ttl, dest);
    return;
  }

  /* -- Step 2: username only submitted, show appropriate auth method -- */

  if (user->totp_secret_enc_len > 0) {
    /* User has TOTP -- show authenticator code form with email fallback */
    int has_email_fallback = user->has_email && user->email_verified;
    char esc_username[128], esc_return_to[RETURN_TO_MAX * 6];
    char enc_username[256];
    html_escape(username, esc_username, sizeof(esc_username));
    html_escape(return_to, esc_return_to, sizeof(esc_return_to));
    url_encode(username, enc_username, sizeof(enc_username));

    ForgoTplVar vars[] = {
        {"username", esc_username},
        {"return_to", esc_return_to},
        {"email_fallback", has_email_fallback ? "1" : NULL},
        {"enc_username", enc_username},
    };
    send_page(ctx, 200, asset_login_totp_html, vars, 4, NULL);
  } else if (user->has_email && user->email_verified) {
    /* No TOTP, verified email -- send OTP proactively */
    login_send_email_otp(ctx, user, username, return_to, 0);
  } else if (user->has_email && !user->email_verified) {
    /* Email not verified yet */
    send_page(ctx, 200, asset_verify_email_unverified_html, NULL, 0, NULL);
  } else {
    /* No email, no TOTP -- cannot log in */
    login_error(ctx, return_to,
                "Account setup is not complete. Please contact an admin.");
  }
}

static void handle_logout_post(ForgoHttpCtx *ctx) {
  char sid[128];
  const char *user_id = validate_user_session(ctx);
  if (request_session(ctx, sid, sizeof(sid)) == 0) {
    if (g_store->ops->revoke_user_session(g_store, sid) != 0 &&
        g_store->ops->find_user_session(g_store, sid)) {
      forgo_http_respond(ctx, 503, "text/plain",
                         "Not logged out. Please try again.");
      return;
    }
    sse_buffer_session(sid, user_id ? user_id : "", 1);
    g_sse_gen_sessions++;
  }
  if (user_id)
    forgo_auth_admin_audit_log(&g_admin, "user.logout", user_id, "user", "",
                               ctx->client_ip, "", 0);
  char extra[512];
  snprintf(extra, sizeof(extra),
           "Set-Cookie: forgo_sid=; HttpOnly; SameSite=Lax; Path=/; "
           "Max-Age=0%s\r\n"
           "Location: /login\r\n",
           secure_flag());
  forgo_http_respond_extra(ctx, 302, "text/html; charset=utf-8", extra, "");
}

/* ========================================================================= */
/*  Email OTP Login (for users without TOTP)                                 */
/* ========================================================================= */

static void handle_email_code_get(ForgoHttpCtx *ctx) {
  char username[64], send_flag[8];
  const char *v;
  v = forgo_http_query(ctx, "username");
  snprintf(username, sizeof(username), "%s", v ? v : "");
  v = forgo_http_query(ctx, "send");
  snprintf(send_flag, sizeof(send_flag), "%s", v ? v : "");

  const ForgoAuthStoreUser *user =
      g_store->ops->find_user_by_username(g_store, username);
  if (!user || !user->has_email || !user->email_verified ||
      user->status == FORGO_AUTH_STORE_USER_PENDING ||
      user->status == FORGO_AUTH_STORE_USER_DISABLED) {
    /* For AJAX calls (send=1), return JSON; otherwise redirect */
    if (send_flag[0])
      forgo_http_json(ctx, 400, "{\"error\":\"not available\"}");
    else
      forgo_http_redirect(ctx, "/login");
    return;
  }

  const ForgoAuthStoreUser copy = *user;
  char return_to[RETURN_TO_MAX];
  sanitize_redirect_url(forgo_http_query(ctx, "return_to"), return_to,
                        sizeof(return_to));
  login_send_email_otp(ctx, &copy, username, return_to, send_flag[0] != 0);
}

/* handle_email_code_post removed -- email OTP now handled in handle_login_post */

/* ========================================================================= */
/*  TOTP Setup Handler (for SETUP_REQUIRED users)                            */
/* ========================================================================= */

static void handle_totp_setup_get(ForgoHttpCtx *ctx) {
  const char *user_id = validate_user_session_any(ctx);
  if (!user_id) {
    forgo_http_redirect(ctx, "/login");
    return;
  }

  const ForgoAuthStoreUser *user = g_store->ops->find_user(g_store, user_id);
  if (!user) {
    forgo_http_redirect(ctx, "/login");
    return;
  }

  /* Generate a TOTP secret */
  uint8_t totp_secret[20];
  forgo_crypto_random_bytes(totp_secret, 20);

  char totp_b32[64];
  base32_encode(totp_secret, 20, totp_b32, sizeof(totp_b32));

  /* Build otpauth URI for QR code */
  char otpauth[512];
  snprintf(otpauth, sizeof(otpauth),
           "otpauth://totp/forgo:%s?secret=%s&issuer=forgo", user->username,
           totp_b32);

  /* Store TOTP secret server-side in the session (FIX-06) */
  {
    char sid[128];
    char sealed[FORGO_AUTH_VAULT_PENDING_HEX];
    if (request_session(ctx, sid, sizeof(sid)) != 0) {
      forgo_http_redirect(ctx, "/login");
      return;
    }
    forgo_auth_vault_seal_pending(&g_vault, sid, totp_secret, sealed);
    if (g_store->ops->set_session_totp(g_store, sid, sealed) != 0) {
      forgo_http_respond(ctx, 500, "text/plain", "Internal Server Error");
      return;
    }
  }

  /* Where the login was going goes on through this */
  char return_to[RETURN_TO_MAX], esc_return_to[RETURN_TO_MAX * 6];
  sanitize_redirect_url(forgo_http_query(ctx, "return_to"), return_to,
                        sizeof(return_to));
  html_escape(return_to, esc_return_to, sizeof(esc_return_to));

  ForgoTplVar vars[] = {
      {"totp_b32", totp_b32},
      {"otpauth", otpauth},
      {"return_to", esc_return_to},
      {"skip_to", return_to[0] ? esc_return_to : "/"},
  };
  send_page(ctx, 200, asset_totp_setup_html, vars, 4, NULL);
}

static void handle_totp_setup_post(ForgoHttpCtx *ctx) {
  const char *user_id = validate_user_session_any(ctx);
  if (!user_id) {
    forgo_http_redirect(ctx, "/login");
    return;
  }

  const ForgoAuthStoreUser *found_user =
      g_store->ops->find_user(g_store, user_id);
  if (!found_user) {
    forgo_http_redirect(ctx, "/login");
    return;
  }
  ForgoAuthStoreUser user_copy = *found_user, *user = &user_copy;

  char totp_code[16];
  const char *v;
  v = forgo_http_body(ctx, "totp_code");
  snprintf(totp_code, sizeof(totp_code), "%s", v ? v : "");

  char return_to[RETURN_TO_MAX], enc_return_to[RETURN_TO_MAX * 3];
  char again[RETURN_TO_MAX * 3 + 64] = "/account/totp/setup";
  sanitize_redirect_url(forgo_http_body(ctx, "return_to"), return_to,
                        sizeof(return_to));
  if (return_to[0]) {
    url_encode(return_to, enc_return_to, sizeof(enc_return_to));
    snprintf(again, sizeof(again), "/account/totp/setup?return_to=%s",
             enc_return_to);
  }

  /* Read TOTP secret from server-side session, not from client (FIX-06) */
  uint8_t totp_secret[20];
  char sid[128];
  const ForgoAuthStoreUserSession *sess = NULL;
  if (request_session(ctx, sid, sizeof(sid)) == 0)
    sess = g_store->ops->find_user_session(g_store, sid);
  if (!sess || forgo_auth_vault_open_pending(
                   &g_vault, sid, sess->pending_totp_hex, totp_secret) != 0) {
    forgo_http_respond(ctx, 400, "text/plain", "Invalid TOTP secret");
    return;
  }

  /* Verify TOTP code */
  if (forgo_crypto_totp_verify(totp_secret, 20, (uint64_t)time(NULL), 1,
                               totp_code, 0, &user->totp_last_step) != 0) {
    forgo_crypto_wipe(totp_secret, sizeof(totp_secret));
    http_status_page(ctx, 200, "Invalid Code",
                     "The authenticator code was incorrect.", again,
                     "Try again");
    return;
  }

  /* Encrypt and store TOTP secret */
  int saved = forgo_auth_vault_set_totp(&g_vault, user, totp_secret, 20) == 0;
  forgo_crypto_wipe(totp_secret, sizeof(totp_secret));

  /* Generate recovery codes */
  char recovery_codes[FORGO_AUTH_VAULT_CODES][FORGO_AUTH_VAULT_CODE_LEN + 1];
  saved = saved &&
          forgo_auth_vault_new_codes(&g_vault, user, recovery_codes) == 0 &&
          g_store->ops->set_user_totp(g_store, user) == 0;
  if (!saved) {
    forgo_crypto_wipe(recovery_codes, sizeof(recovery_codes));
    forgo_http_respond(ctx, 500, "text/plain", "Internal Server Error");
    return;
  }

  /* The codes are shown now or never, also if the store fails from here on */
  g_store->ops->set_session_totp(g_store, sid, "");
  g_store->failed = 0;

  forgo_auth_admin_audit_log(&g_admin, "user.totp_enrolled", user_id, "user",
                             "", ctx->client_ip, "", 0);

  /* Show recovery codes (one-time display) */
  char codes_buf[512];
  int cpos = 0;
  for (int i = 0; i < FORGO_AUTH_VAULT_CODES; i++) {
    cpos += snprintf(codes_buf + cpos, sizeof(codes_buf) - (size_t)cpos, "%s%s",
                     recovery_codes[i],
                     (i < FORGO_AUTH_VAULT_CODES - 1) ? "<br>" : "");
  }
  forgo_crypto_wipe(recovery_codes, sizeof(recovery_codes));

  char esc_next[RETURN_TO_MAX * 6];
  html_escape(return_to[0] ? return_to : "/account", esc_next,
              sizeof(esc_next));
  ForgoTplVar vars[] = {
      {"codes", codes_buf},
      {"next_link", esc_next},
      {"home_link", NULL},
  };
  send_page(ctx, 200, asset_recovery_codes_html, vars, 3, NULL);
}

/* ========================================================================= */
/*  User Registration Handler                                                */
/* ========================================================================= */

static void handle_register_get(ForgoHttpCtx *ctx) {
  if (!g_config.registration_enabled) {
    forgo_http_respond(ctx, 403, "text/plain",
                       "Registration is not enabled on this server.");
    return;
  }

  ForgoTplVar vars[] = {{"error", NULL}};
  send_page(ctx, 200, asset_register_html, vars, 1, NULL);
}

static void handle_register_post(ForgoHttpCtx *ctx) {
  if (!g_config.registration_enabled) {
    forgo_http_respond(ctx, 403, "text/plain",
                       "Registration is not enabled on this server.");
    return;
  }

  char username[64], display_name[128], email[256];
  int name_fits;
  {
    const char *_v = forgo_http_body(ctx, "username");
    snprintf(username, sizeof(username), "%s", _v ? _v : "");
  }
  {
    const char *_v = forgo_http_body(ctx, "display_name");
    name_fits = (size_t)snprintf(display_name, sizeof(display_name), "%s",
                                 _v ? _v : "") < sizeof(display_name);
  }
  {
    const char *_v = forgo_http_body(ctx, "email");
    snprintf(email, sizeof(email), "%s", _v ? _v : "");
  }

  if (!username[0] || !display_name[0] || !email[0]) {
    ForgoTplVar vars[] = {
        {"error", "<p class=\"text-center\" style=\"color:#c00;margin-top:"
                  "16px\">All fields are required.</p>"}};
    send_page(ctx, 200, asset_register_html, vars, 1, NULL);
    return;
  }

  if (!name_fits || !forgo_auth_util_is_plain_text(display_name) ||
      !forgo_auth_util_is_email(email)) {
    ForgoTplVar vars[] = {
        {"error", "<p class=\"text-center\" style=\"color:#c00;margin-top:"
                  "16px\">Invalid name or email address.</p>"}};
    send_page(ctx, 200, asset_register_html, vars, 1, NULL);
    return;
  }

  /* Check username availability */
  char avail_json[256];
  forgo_auth_admin_check_username(&g_admin, username, avail_json,
                                  sizeof(avail_json));
  if (!strstr(avail_json, "\"available\"")) {
    ForgoTplVar vars[] = {
        {"error", "<p class=\"text-center\" style=\"color:#c00;margin-top:"
                  "16px\">Username is not available.</p>"}};
    send_page(ctx, 200, asset_register_html, vars, 1, NULL);
    return;
  }

  /* Create pending user */
  ForgoAuthStoreUser new_user = {0}, *u = &new_user;

  /* Generate user_id */
  uint8_t id_bytes[8];
  forgo_crypto_random_bytes(id_bytes, 8);
  char id_hex[17];
  for (int i = 0; i < 8; i++) {
    id_hex[i * 2] = "0123456789abcdef"[id_bytes[i] >> 4];
    id_hex[i * 2 + 1] = "0123456789abcdef"[id_bytes[i] & 0x0F];
  }
  id_hex[16] = '\0';
  snprintf(u->user_id, sizeof(u->user_id), "usr_%s", id_hex);
  snprintf(u->username, sizeof(u->username), "%s", username);
  snprintf(u->display_name, sizeof(u->display_name), "%s", display_name);
  u->status = FORGO_AUTH_STORE_USER_PENDING;
  u->created_at = time(NULL);

  /* Encrypt the address, and hash it to find duplicates */
  if (forgo_auth_vault_set_email(&g_vault, u, email) != 0) {
    ForgoTplVar vars[] = {
        {"error", "<p class=\"text-center\" style=\"color:#c00;margin-top:"
                  "16px\">Invalid email address.</p>"}};
    send_page(ctx, 200, asset_register_html, vars, 1, NULL);
    return;
  }

  if (g_store->ops->add_user(g_store, u) != 0) {
    forgo_http_respond(ctx, 500, "text/plain", "Internal Server Error");
    return;
  }

  /* Without the link the account would be of no use, and keep the name */
  if (send_verification_email(u, email) != 0) {
    g_store->ops->remove_user(g_store, u->user_id);
    http_status_page(ctx, 503, "Please Try Again in a Minute",
                     "The email with your verification link can't be sent at "
                     "the moment.",
                     "/register", "Back");
    return;
  }
  forgo_auth_admin_audit_log(&g_admin, "user.registered", u->user_id, "user",
                             "", ctx->client_ip, "", 0);

  http_status_page(ctx, 200, "Check Your Email",
                   "Your account has been created. Check your email for a "
                   "verification link to activate your account.",
                   "/login", "Back to sign in");
}

/* ========================================================================= */
/*  Invite Redemption Handler                                                */
/* ========================================================================= */

/* Base32 encoding for TOTP secret display */
static void base32_encode(const uint8_t *data, size_t len, char *out,
                          size_t out_cap) {
  static const char b32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  size_t o = 0;
  int bits = 0;
  uint32_t acc = 0;
  for (size_t i = 0; i < len; i++) {
    acc = (acc << 8) | data[i];
    bits += 8;
    while (bits >= 5 && o < out_cap - 1) {
      bits -= 5;
      out[o++] = b32[(acc >> bits) & 0x1F];
    }
  }
  if (bits > 0 && o < out_cap - 1) {
    out[o++] = b32[(acc << (5 - bits)) & 0x1F];
  }
  out[o] = '\0';
}

static void handle_invite_get(ForgoHttpCtx *ctx) {
  const char *code = forgo_http_param(ctx, "code");
  if (!code)
    code = "";
  const ForgoAuthStoreInvite *inv = g_store->ops->find_invite(g_store, code);
  if (!inv || inv->used || inv->expires_at < time(NULL)) {
    send_page(ctx, 404, asset_invite_invalid_html, NULL, 0, NULL);
    return;
  }

  const char *reserved = inv->reserved_username;
  const char *readonly = reserved[0] ? "readonly" : "";
  const char *label = reserved[0] ? "Your Username" : "Choose a Username";
  const char *extra_style =
      reserved[0] ? ";color:var(--fg-3);cursor:not-allowed" : "";

  ForgoTplVar inv_vars[] = {
      {"code", code},
      {"username_label", label},
      {"username", reserved[0] ? reserved : ""},
      {"readonly", readonly[0] ? readonly : NULL},
      {"extra_style", extra_style[0] ? extra_style : NULL},
      {"error", NULL},
  };
  send_page(ctx, 200, asset_invite_html, inv_vars, 6, NULL);
}

static void http_status_page(ForgoHttpCtx *ctx, int status, const char *title,
                             const char *body_html, const char *link_href,
                             const char *link_text) {
  ForgoTplVar vars[] = {
      {"title", title},
      {"body", body_html},
      {"link_href", link_href},
      {"link_text", link_text},
  };
  send_page(ctx, status, asset_status_html, vars, 4, NULL);
}

static void http_status_page_with_headers(
    ForgoHttpCtx *ctx, int status, const char *extra_headers, const char *title,
    const char *body_html, const char *link_href, const char *link_text) {
  ForgoTplVar vars[] = {
      {"title", title},
      {"body", body_html},
      {"link_href", link_href},
      {"link_text", link_text},
  };
  send_page(ctx, status, asset_status_html, vars, 4, extra_headers);
}

static void invite_error_page(ForgoHttpCtx *ctx, const char *title,
                              const char *message) {
  http_status_page(ctx, 200, title, message, NULL, NULL);
}

static void handle_invite_post(ForgoHttpCtx *ctx) {
  const char *code = forgo_http_param(ctx, "code");
  if (!code)
    code = "";
  const ForgoAuthStoreInvite *found_inv =
      g_store->ops->find_invite(g_store, code);
  const ForgoAuthStoreInvite inv_copy =
      found_inv ? *found_inv : (ForgoAuthStoreInvite){0};
  const ForgoAuthStoreInvite *inv = found_inv ? &inv_copy : NULL;
  if (!inv || inv->used || inv->expires_at < time(NULL)) {
    invite_error_page(ctx, "Invite No Longer Valid",
                      "This invite link has expired, already been used, "
                      "or was deleted by an admin.");
    return;
  }

  char username[64], display_name[128], email[256], totp_code[16],
      totp_secret_hex[64];
  int name_fits;
  {
    const char *_v = forgo_http_body(ctx, "username");
    snprintf(username, sizeof(username), "%s", _v ? _v : "");
  }
  {
    const char *_v = forgo_http_body(ctx, "display_name");
    name_fits = (size_t)snprintf(display_name, sizeof(display_name), "%s",
                                 _v ? _v : "") < sizeof(display_name);
  }
  {
    const char *_v = forgo_http_body(ctx, "email");
    snprintf(email, sizeof(email), "%s", _v ? _v : "");
  }
  {
    const char *_v = forgo_http_body(ctx, "totp_code");
    snprintf(totp_code, sizeof(totp_code), "%s", _v ? _v : "");
  }
  {
    const char *_v = forgo_http_body(ctx, "totp_secret");
    snprintf(totp_secret_hex, sizeof(totp_secret_hex), "%s", _v ? _v : "");
  }

  if (!username[0] || !display_name[0]) {
    invite_error_page(ctx, "Missing Fields",
                      "Username and display name are required.");
    return;
  }
  if (g_config.require_email && !email[0]) {
    invite_error_page(ctx, "Email Required",
                      "An email address is required. Please go back and "
                      "enter your email.");
    return;
  }

  if (!name_fits || !forgo_auth_util_is_plain_text(display_name) ||
      (email[0] && !forgo_auth_util_is_email(email))) {
    invite_error_page(ctx, "Invalid Name or Email",
                      "Please go back and check your name and email address.");
    return;
  }

  /* Decode and verify TOTP if provided */
  uint8_t totp_secret[20];
  uint64_t totp_step = 0;
  int has_totp = 0;
  if (totp_code[0] && totp_secret_hex[0]) {
    size_t hex_len = strlen(totp_secret_hex);
    if (hex_len != 40) {
      invite_error_page(ctx, "Invalid Request",
                        "Something went wrong. Please reload the invite page "
                        "and try again.");
      return;
    }
    for (size_t i = 0; i < 20; i++) {
      unsigned int byte;
      if (sscanf(totp_secret_hex + i * 2, "%2x", &byte) != 1) {
        invite_error_page(ctx, "Invalid Request",
                          "Something went wrong. Please reload the invite page "
                          "and try again.");
        return;
      }
      totp_secret[i] = (uint8_t)byte;
    }
    if (forgo_crypto_totp_verify(totp_secret, 20, (uint64_t)time(NULL), 1,
                                 totp_code, 0, &totp_step) != 0) {
      forgo_crypto_wipe(totp_secret, sizeof(totp_secret));
      http_status_page(ctx, 200, "Invalid Code",
                       "The authenticator code was incorrect. "
                       "Please go back and try again.",
                       NULL, NULL);
      return;
    }
    has_totp = 1;
  }

  /* Check username availability */
  char avail_json[256];
  /* If reserved_username is set, only allow that username */
  if (inv->reserved_username[0] &&
      strcmp(username, inv->reserved_username) != 0) {
    forgo_crypto_wipe(totp_secret, sizeof(totp_secret));
    invite_error_page(ctx, "Username Mismatch",
                      "This invite is for a specific username that doesn't "
                      "match what was submitted. Please reload the invite "
                      "page and try again.");
    return;
  }
  forgo_auth_admin_check_username(&g_admin, username, avail_json,
                                  sizeof(avail_json));
  /* A name that is reserved for this invite isn't available to others, but it
     may have been taken before it was reserved */
  int username_ok =
      inv->reserved_username[0]
          ? !g_store->ops->find_user_by_username(g_store, username)
          : strstr(avail_json, "\"available\"") != NULL;
  if (!username_ok) {
    forgo_crypto_wipe(totp_secret, sizeof(totp_secret));
    char esc_inv_username[128], err_msg[512];
    html_escape(username, esc_inv_username, sizeof(esc_inv_username));
    snprintf(err_msg, sizeof(err_msg),
             "The username <strong>@%s</strong> was taken since this "
             "invite page was loaded. Please go back and choose a different "
             "username.",
             esc_inv_username);
    invite_error_page(ctx, "Username Unavailable", err_msg);
    return;
  }

  /* Check email availability BEFORE creating the user */
  uint8_t email_hash[32];
  if (email[0]) {
    if (forgo_auth_vault_email_hash(&g_vault, email, email_hash) == 0) {
      const ForgoAuthStoreUser *dup =
          g_store->ops->find_user_by_email_hash(g_store, email_hash);
      if (dup) {
        forgo_crypto_wipe(totp_secret, sizeof(totp_secret));
        invite_error_page(ctx, "Email Already Registered",
                          "This email belongs to another account. Please use "
                          "a different email or sign in to that account.");
        return;
      }
    }
  }

  /* Create user */
  ForgoAuthStoreUser new_user = {0}, *u = &new_user;

  uint8_t id_bytes[8];
  forgo_crypto_random_bytes(id_bytes, 8);
  char id_hex[17];
  for (int i = 0; i < 8; i++) {
    id_hex[i * 2] = "0123456789abcdef"[id_bytes[i] >> 4];
    id_hex[i * 2 + 1] = "0123456789abcdef"[id_bytes[i] & 0x0F];
  }
  id_hex[16] = '\0';
  snprintf(u->user_id, sizeof(u->user_id), "usr_%s", id_hex);
  snprintf(u->username, sizeof(u->username), "%s", username);
  snprintf(u->display_name, sizeof(u->display_name), "%s", display_name);
  u->created_at = time(NULL);
  u->totp_last_step = totp_step; /* the code doesn't log in again */

  /* An address was checked above */
  if (email[0] && forgo_auth_vault_set_email(&g_vault, u, email) != 0) {
    forgo_crypto_wipe(totp_secret, sizeof(totp_secret));
    invite_error_page(ctx, "Invalid Name or Email",
                      "Please go back and check your email address.");
    return;
  }

  /* Set initial status: EMAIL_UNVERIFIED if has email, else ACTIVE */
  u->status = u->has_email ? FORGO_AUTH_STORE_USER_EMAIL_UNVERIFIED
                           : FORGO_AUTH_STORE_USER_ACTIVE;

  /* Encrypt TOTP secret (if provided) */
  int sealed = 1;
  if (has_totp)
    sealed = forgo_auth_vault_set_totp(&g_vault, u, totp_secret, 20) == 0;
  forgo_crypto_wipe(totp_secret, sizeof(totp_secret));

  /* Generate recovery codes (only if TOTP enrolled) */
  char recovery_codes[FORGO_AUTH_VAULT_CODES][FORGO_AUTH_VAULT_CODE_LEN + 1];
  memset(recovery_codes, 0, sizeof(recovery_codes));
  if (has_totp)
    sealed =
        sealed && forgo_auth_vault_new_codes(&g_vault, u, recovery_codes) == 0;
  if (!sealed) {
    forgo_http_respond(ctx, 500, "text/plain", "Internal Server Error");
    return;
  }

  int added = g_store->ops->redeem_invite(g_store, code, time(NULL), u);
  if (added != 0) {
    forgo_crypto_wipe(recovery_codes, sizeof(recovery_codes));
    if (added > 0)
      invite_error_page(ctx, "Invite No Longer Valid",
                        "This invite link has already been used.");
    else
      invite_error_page(ctx, "Account Not Created",
                        "Somebody may have taken this username just now. Your "
                        "invite is still valid: please go back and try again.");
    return;
  }
  forgo_auth_admin_audit_log(&g_admin, "invite.redeemed", u->user_id, "user",
                             code, ctx->client_ip, "", 0);

  int mailed = u->has_email && send_verification_email(u, email) >= 0;

  /* The account is there: if the rest fails, the user can log in, and has seen
     the recovery codes */
  char session_id[64], cookies[1024] = "";
  if (create_user_session(u->user_id, has_totp ? "totp" : "invite",
                          ctx->client_ip, ctx->user_agent, session_id,
                          sizeof(session_id)) == 0)
    session_cookies(ctx, u->user_id, session_id, g_config.user_session_ttl,
                    cookies, sizeof(cookies));
  g_store->failed = 0;

  /* Without TOTP: show success page directing user to verify email */
  if (!has_totp) {
    forgo_crypto_wipe(recovery_codes, sizeof(recovery_codes));
    const char *next_msg =
        mailed ? "Check your email to verify your account, then sign in."
        : u->has_email
            ? "Your account has been created. The verification email couldn't "
              "be sent: ask for another on your account page."
            : "Your account has been created. You can now sign in.";
    http_status_page_with_headers(ctx, 200, cookies, "Account Created",
                                  next_msg, "/login", "Sign In");
    g_sse_gen_stats++;
    g_sse_gen_users++;
    return;
  }

  /* Show recovery codes page (one-time display, TOTP users only) */
  char codes_buf[512];
  int cpos2 = 0;
  for (int i = 0; i < FORGO_AUTH_VAULT_CODES; i++) {
    cpos2 += snprintf(codes_buf + cpos2, sizeof(codes_buf) - (size_t)cpos2,
                      "%s%s", recovery_codes[i],
                      (i < FORGO_AUTH_VAULT_CODES - 1) ? "<br>" : "");
  }
  forgo_crypto_wipe(recovery_codes, sizeof(recovery_codes));

  ForgoTplVar rc_vars[] = {
      {"codes", codes_buf},
      {"next_link", NULL},
      {"home_link", "1"},
  };
  send_page(ctx, 200, asset_recovery_codes_html, rc_vars, 3, cookies);
}

/* ========================================================================= */
/*  Userinfo Handler (OIDC)                                                  */
/* ========================================================================= */

static void bearer_error(ForgoHttpCtx *ctx, int status, const char *error) {
  char json[96], header[128];
  snprintf(json, sizeof(json), "{\"error\":\"%s\"}", error);
  snprintf(header, sizeof(header),
           "WWW-Authenticate: Bearer realm=\"forgo\", error=\"%s\"\r\n", error);
  forgo_http_respond_extra(ctx, status, "application/json", header, json);
}

static void handle_userinfo(ForgoHttpCtx *ctx) {
  char token[FORGO_AUTH_OAUTH_MAX_TOKEN];
  if (parse_bearer_token(ctx->auth_header ? ctx->auth_header : "", token,
                         sizeof(token)) != 0) {
    bearer_error(ctx, 401, "invalid_token");
    return;
  }

  char json[FORGO_AUTH_OAUTH_MAX_JSON];
  int n = forgo_auth_oauth_userinfo(g_srv, token, json, sizeof(json));
  if (n == FORGO_AUTH_OAUTH_ERR_INVALID_SCOPE) {
    bearer_error(ctx, 403, "insufficient_scope");
    return;
  }
  if (n <= 0) {
    bearer_error(ctx, 401, "invalid_token");
    return;
  }

  forgo_http_json(ctx, 200, json);
}

/* ========================================================================= */
/*  Username Check Handler                                                   */
/* ========================================================================= */

static void handle_username_check(ForgoHttpCtx *ctx) {
  char username[64];
  {
    const char *_v = forgo_http_query(ctx, "q");
    snprintf(username, sizeof(username), "%s", _v ? _v : "");
  }

  char json[256];
  forgo_auth_admin_check_username(&g_admin, username, json, sizeof(json));
  forgo_http_json(ctx, 200, json);
}

/* ========================================================================= */
/*  Rate Limiting (per-IP token bucket)                                      */
/* ========================================================================= */

#define RL_SLOTS 4096
#define RL_LIMIT 100     /* requests per window, without /static/ */
#define RL_WINDOW_SEC 60 /* window duration */

typedef struct {
  uint32_t hash;
  int count;
  time_t window_start;
} RlEntry;

static RlEntry rl_table[RL_SLOTS];

/* What stands for one client: one user may have all of an IPv6 /64 */
static void network_of(const char *ip, char out[INET6_ADDRSTRLEN]) {
  struct in6_addr v6;
  snprintf(out, INET6_ADDRSTRLEN, "%s", ip);
  if (inet_pton(AF_INET6, ip, &v6) == 1 && !IN6_IS_ADDR_V4MAPPED(&v6)) {
    memset(v6.s6_addr + 8, 0, 8);
    inet_ntop(AF_INET6, &v6, out, INET6_ADDRSTRLEN);
  }
}

static int rate_limit_check(const char *ip_str) {
  char key[INET6_ADDRSTRLEN];
  network_of(ip_str, key);
  uint32_t h = forgo_auth_util_fnv1a(key);
  RlEntry *e = &rl_table[h % RL_SLOTS];
  time_t now = time(NULL);

  if (e->hash != h || now - e->window_start >= RL_WINDOW_SEC) {
    e->hash = h;
    e->count = 1;
    e->window_start = now;
    return 0; /* allowed */
  }
  if (e->count >= RL_LIMIT)
    return -1; /* rate limited */
  e->count++;
  return 0;
}

/* ========================================================================= */
/*  SSE Helpers                                                              */
/* ========================================================================= */

static int sse_write(int fd, const char *data, size_t len) {
  if (forgo_http_server_send(g_http, fd, data, len) == 0)
    return 0;
  /* Closed. Its number may soon be another client's: forget it at once. The
     entry goes with the next heartbeat. */
  for (int i = 0; i < g_sse_count_admin; i++)
    if (g_sse_admin[i].fd == fd)
      g_sse_admin[i].fd = -1;
  for (int i = 0; i < g_sse_count_user; i++)
    if (g_sse_user[i].fd == fd)
      g_sse_user[i].fd = -1;
  return -1;
}

/* ---- SSE Pool abstraction ---- */

typedef struct {
  SseConn *conns;
  int *count;
  int max;
} SsePool;

static SsePool g_sse_pool_admin;
static SsePool g_sse_pool_user;

static void sse_pool_remove(SsePool *pool, int idx) {
  if (idx < 0 || idx >= *pool->count)
    return;
  forgo_http_server_close(g_http, pool->conns[idx].fd);
  pool->conns[idx] = pool->conns[*pool->count - 1];
  (*pool->count)--;
}

static void sse_pool_broadcast_heartbeat(SsePool *pool) {
  time_t now = time(NULL);
  for (int i = *pool->count - 1; i >= 0; i--) {
    if (sse_write(pool->conns[i].fd, ":heartbeat\n\n", 12) != 0)
      sse_pool_remove(pool, i);
    else
      pool->conns[i].last_write = now;
  }
}

static void sse_remove(int idx) {
  sse_pool_remove(&g_sse_pool_admin, idx);
}

/* The client of a stream has gone. */
static void sse_closed(int fd) {
  for (int i = g_sse_count_admin - 1; i >= 0; i--)
    if (g_sse_admin[i].fd == fd)
      sse_pool_remove(&g_sse_pool_admin, i);
  for (int i = g_sse_count_user - 1; i >= 0; i--)
    if (g_sse_user[i].fd == fd)
      sse_pool_remove(&g_sse_pool_user, i);
}

/* A stream ends with the session it was opened in, wherever that was ended. */
static void sse_check_sessions(void) {
  for (int i = g_sse_count_admin - 1; i >= 0; i--)
    if (g_sse_admin[i].session_id[0] &&
        !verify_session_cookie(g_sse_admin[i].session_id))
      sse_pool_remove(&g_sse_pool_admin, i);
  for (int i = g_sse_count_user - 1; i >= 0; i--) {
    const ForgoAuthStoreUserSession *u =
        g_store->ops->find_user_session(g_store, g_sse_user[i].session_id);
    if (!u || u->expires_at < time(NULL))
      sse_pool_remove(&g_sse_pool_user, i);
  }
}

static void sse_send_event(int fd, const char *event, const char *data) {
  size_t cap = strlen(event) + strlen(data) + 32;
  char *buf = malloc(cap);
  if (!buf)
    return;
  int n = snprintf(buf, cap, "event: %s\ndata: %s\n\n", event, data);
  sse_write(fd, buf, (size_t)n);
  free(buf);
}

static void sse_buffer_entity(const char *id, int action) {
  if (g_sse_entity_buf_count >= SSE_ENTITY_BUF_MAX) {
    g_sse_entity_overflow = 1;
    return;
  }
  for (int i = 0; i < g_sse_entity_buf_count; i++) {
    if (strcmp(g_sse_entity_buf[i].id, id) == 0) {
      g_sse_entity_buf[i].action = action;
      return;
    }
  }
  snprintf(g_sse_entity_buf[g_sse_entity_buf_count].id,
           sizeof(g_sse_entity_buf[0].id), "%s", id);
  g_sse_entity_buf[g_sse_entity_buf_count].action = action;
  g_sse_entity_buf_count++;
}

static void sse_broadcast_heartbeat(void) {
  sse_pool_broadcast_heartbeat(&g_sse_pool_admin);
}

static void sse_broadcast_events(void) {
  if (!g_store->ops->audit_event_seq)
    return;

  int current_seq = g_store->ops->audit_event_seq(g_store);
  if (current_seq < 0)
    return; /* can't be known now: not that there are none */

  /* Cross-replica user change detection */
  {
    static int s_last_audit_seq = 0;
    int delta = (current_seq - s_last_audit_seq + 4096) % 4096;
    if (delta > 0 && delta <= 64) {
      ForgoAuthStoreAuditFilter f = {
          .event_prefix = NULL, .since = 0, .severity = -1};
      ForgoAuthStoreAuditEvent evts[64];
      int n = g_store->ops->list_audit_events(g_store, &f, evts,
                                              delta < 64 ? delta : 64);
      for (int j = 0; j < n && j < delta; j++) {
        if (strncmp(evts[j].event, "admin.user.", 11) == 0 ||
            strcmp(evts[j].event, "user.email_verified") == 0) {
          if (evts[j].target_id[0]) {
            int act = 0; /* updated */
            if (strstr(evts[j].event, "created"))
              act = 1;
            else if (strstr(evts[j].event, "deleted")) {
              act = 2;
              user_sse_kick(evts[j].target_id, "deleted");
            } else if (strstr(evts[j].event, "updated")) {
              const ForgoAuthStoreUser *u =
                  g_store->ops->find_user(g_store, evts[j].target_id);
              if (u && u->status == FORGO_AUTH_STORE_USER_DISABLED)
                user_sse_kick(evts[j].target_id, "disabled");
            }
            sse_buffer_entity(evts[j].target_id, act);
            g_sse_gen_users++;
          }
        }
      }
    }
    s_last_audit_seq = current_seq;
  }

  if (g_sse_count_admin == 0)
    return;

  time_t now = time(NULL);

  /* Check each SSE connection for new events */
  for (int i = g_sse_count_admin - 1; i >= 0; i--) {
    if (g_sse_admin[i].last_seq == current_seq)
      continue;

    /* Fetch events newer than what this client has seen */
    ForgoAuthStoreAuditFilter f = {
        .event_prefix = NULL,
        .since = 0,
        .severity = -1,
    };
    ForgoAuthStoreAuditEvent events[64];
    int count = g_store->ops->list_audit_events(g_store, &f, events, 64);

    /* Send events that are newer (seq > last_seq) */
    /* Events are newest-first, so walk backwards to send oldest-first */
    int delta = (current_seq - g_sse_admin[i].last_seq + 4096) % 4096;
    if (delta > count)
      delta = count;

    for (int j = delta - 1; j >= 0; j--) {
      char json[FORGO_AUTH_ADMIN_MAX_JSON];
      ForgoJsonWriter w;
      forgo_json_writer_init(&w, json, sizeof(json));
      forgo_auth_admin_json_write_audit_event(&w, &events[j]);
      sse_send_event(g_sse_admin[i].fd, "audit", json);
    }

    g_sse_admin[i].last_seq = current_seq;
    g_sse_admin[i].last_write = now;
  }
}

static void sse_broadcast_stats(void) {
  if (g_sse_count_admin == 0)
    return;

  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  forgo_auth_admin_log_stats(&g_admin, json, sizeof(json));

  time_t now = time(NULL);
  for (int i = g_sse_count_admin - 1; i >= 0; i--) {
    if (sse_write(g_sse_admin[i].fd, "event: stats\ndata: ", 19) != 0 ||
        sse_write(g_sse_admin[i].fd, json, strlen(json)) != 0 ||
        sse_write(g_sse_admin[i].fd, "\n\n", 2) != 0) {
      sse_remove(i);
    } else {
      g_sse_admin[i].last_write = now;
    }
  }
}

static void sse_broadcast_users(void) {
  if (g_sse_count_admin == 0)
    goto reset;
  if (g_sse_entity_overflow) {
    static const char reload[] = "event: users\ndata: reload\n\n";
    for (int i = g_sse_count_admin - 1; i >= 0; i--) {
      if (sse_write(g_sse_admin[i].fd, reload, sizeof(reload) - 1) != 0)
        sse_remove(i);
      else
        g_sse_admin[i].last_write = time(NULL);
    }
    goto reset;
  }

  if (g_sse_entity_buf_count == 0)
    goto reset;

  /* Build coalesced entity event */
  {
    char json[FORGO_AUTH_ADMIN_MAX_JSON];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, json, sizeof(json));
    forgo_json_write_obj_open(&w);
    forgo_json_write_key(&w, "changes");
    forgo_json_write_arr_open(&w);
    for (int i = 0; i < g_sse_entity_buf_count; i++) {
      static const char *actions[] = {"updated", "created", "deleted"};
      forgo_json_write_obj_open(&w);
      forgo_json_write_kv_str(&w, "action",
                              actions[g_sse_entity_buf[i].action]);
      if (g_sse_entity_buf[i].action == 2) {
        forgo_json_write_kv_str(&w, "id", g_sse_entity_buf[i].id);
      } else {
        const ForgoAuthStoreUser *u =
            g_store->ops->find_user(g_store, g_sse_entity_buf[i].id);
        if (u) {
          forgo_json_write_key(&w, "data");
          forgo_auth_admin_json_write_user(&w, u);
        }
      }
      forgo_json_write_obj_close(&w);
    }
    forgo_json_write_arr_close(&w);
    forgo_json_write_obj_close(&w);

    time_t now = time(NULL);
    for (int i = g_sse_count_admin - 1; i >= 0; i--) {
      if (sse_write(g_sse_admin[i].fd, "event: users\ndata: ", 19) != 0 ||
          sse_write(g_sse_admin[i].fd, json, strlen(json)) != 0 ||
          sse_write(g_sse_admin[i].fd, "\n\n", 2) != 0) {
        sse_remove(i);
      } else {
        g_sse_admin[i].last_write = now;
      }
    }
  }

reset:
  g_sse_entity_buf_count = 0;
  g_sse_entity_overflow = 0;
}

static void handle_admin_sse(ForgoHttpCtx *ctx) {
  if (g_sse_count_admin >= SSE_MAX_CONNS_ADMIN) {
    forgo_http_json(ctx, 503, "{\"error\":\"too_many_sse_connections\"}");
    return;
  }

  forgo_http_sse_begin(ctx);

  /* Send initial stats event */
  {
    char json[FORGO_AUTH_ADMIN_MAX_JSON];
    forgo_auth_admin_log_stats(&g_admin, json, sizeof(json));
    sse_send_event(ctx->fd, "stats", json);
  }

  /* Register connection */
  int seq = g_store->ops->audit_event_seq
                ? g_store->ops->audit_event_seq(g_store)
                : 0;
  if (seq < 0)
    seq = 0;
  SseConn aconn = {
      .fd = ctx->fd,
      .last_seq = seq,
      .last_write = time(NULL),
  };
  if (has_admin_session(ctx))
    forgo_http_cookie(ctx, "forgo_admin", aconn.session_id,
                      sizeof(aconn.session_id));
  g_sse_admin[g_sse_count_admin++] = aconn;
}

static void sse_broadcast_sessions(void) {
  if (g_sse_count_admin == 0)
    goto reset;

  if (g_sse_session_overflow) {
    static const char reload[] = "event: sessions\ndata: reload\n\n";
    time_t now = time(NULL);
    for (int i = g_sse_count_admin - 1; i >= 0; i--) {
      if (sse_write(g_sse_admin[i].fd, reload, sizeof(reload) - 1) != 0)
        sse_remove(i);
      else
        g_sse_admin[i].last_write = now;
    }
    goto reset;
  }

  if (g_sse_session_buf_count == 0)
    goto reset;

  {
    char json[FORGO_AUTH_ADMIN_MAX_JSON];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, json, sizeof(json));
    forgo_json_write_obj_open(&w);
    forgo_json_write_key(&w, "changes");
    forgo_json_write_arr_open(&w);
    for (int i = 0; i < g_sse_session_buf_count; i++) {
      SseSessionChange *c = &g_sse_session_buf[i];
      forgo_json_write_obj_open(&w);
      if (c->action == 0) {
        forgo_json_write_kv_str(&w, "action", "created");
        /* Look up session data + username */
        const ForgoAuthStoreUserSession *s =
            g_store->ops->find_user_session(g_store, c->session_id);
        if (s) {
          forgo_json_write_key(&w, "data");
          forgo_json_write_obj_open(&w);
          forgo_json_write_kv_str(&w, "session_id", s->session_id);
          forgo_json_write_kv_str(&w, "user_id", s->user_id);
          const ForgoAuthStoreUser *u =
              g_store->ops->find_user(g_store, s->user_id);
          forgo_json_write_kv_str(&w, "username", u ? u->username : "");
          forgo_json_write_kv_str(&w, "auth_method", s->auth_method);
          forgo_json_write_kv_str(&w, "ip", s->ip);
          forgo_json_write_kv_str(&w, "user_agent", s->user_agent);
          forgo_json_write_kv_long(&w, "created_at", (long)s->created_at);
          forgo_json_write_kv_long(&w, "expires_at", (long)s->expires_at);
          forgo_json_write_obj_close(&w);
        }
      } else {
        forgo_json_write_kv_str(&w, "action", "deleted");
        forgo_json_write_kv_str(&w, "id", c->session_id);
        forgo_json_write_kv_str(&w, "user_id", c->user_id);
      }
      forgo_json_write_obj_close(&w);
    }
    forgo_json_write_arr_close(&w);
    forgo_json_write_obj_close(&w);

    time_t now = time(NULL);
    for (int i = g_sse_count_admin - 1; i >= 0; i--) {
      if (sse_write(g_sse_admin[i].fd, "event: sessions\ndata: ", 22) != 0 ||
          sse_write(g_sse_admin[i].fd, json, strlen(json)) != 0 ||
          sse_write(g_sse_admin[i].fd, "\n\n", 2) != 0) {
        sse_remove(i);
      } else {
        g_sse_admin[i].last_write = now;
      }
    }
  }

reset:
  g_sse_session_buf_count = 0;
  g_sse_session_overflow = 0;
}

/* ========================================================================= */
/*  User-Facing SSE (account page live updates)                              */
/* ========================================================================= */

static void user_sse_broadcast_heartbeat(void) {
  sse_pool_broadcast_heartbeat(&g_sse_pool_user);
}

/* Send a user the domains they can join, or have a role in. */
/* The next domain of a list that is read page by page. At the end of a full page
   it reads another one. num is -1 if that fails. */
static void next_page(int *i, int *num, ForgoAuthStoreListQuery *q,
                      ForgoAuthStoreDomain *domains, int page) {
  if (++*i < *num || *num < page)
    return;
  ForgoAuthStoreListResult r;
  q->offset += page;
  *i = 0;
  *num = g_store->ops->list_domains_q(g_store, q, domains, page, &r);
}

/* The applications a user has, or may have. For the caller to free, or NULL */
static char *user_domains_json(const char *user_id) {
  enum { PAGE = 64, CAP = 1024 * 1024 };
  int ok = 0;
  ForgoAuthStoreDomain *domains = calloc(PAGE, sizeof(*domains));
  ForgoAuthStoreUserRole *roles = calloc(256, sizeof(*roles));
  char *json = malloc(CAP);
  int num_roles = -1;
  if (domains && roles && json)
    num_roles =
        g_store->ops->list_user_roles(g_store, user_id, NULL, roles, 256);
  if (num_roles >= 0) {
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, json, CAP);
    forgo_json_write_obj_open(&w);
    forgo_json_write_key(&w, "domains");
    forgo_json_write_arr_open(&w);
    ForgoAuthStoreListQuery q = {
        .limit = PAGE, .sort_col = "domain_id", .status_filter = -1};
    ForgoAuthStoreListResult all;
    int num = g_store->ops->list_domains_q(g_store, &q, domains, PAGE, &all);
    for (int i = 0; i < num; next_page(&i, &num, &q, domains, PAGE)) {
      const ForgoAuthStoreDomain *d = &domains[i];
      if (d->unreadable)
        continue;
      int member = 0;
      for (int r = 0; r < num_roles; r++)
        member |= strcmp(roles[r].domain_id, d->domain_id) == 0 &&
                  forgo_auth_store_find_role(d, roles[r].role_name) != NULL;
      if (!member && !d->discoverable)
        continue;
      forgo_json_write_obj_open(&w);
      forgo_json_write_kv_str(&w, "domain_id", d->domain_id);
      forgo_json_write_kv_str(&w, "display_name", d->display_name);
      forgo_json_write_kv_str(&w, "audience_url", d->audience_url);
      forgo_json_write_kv_str(&w, "description", d->description);
      forgo_json_write_kv_bool(&w, "discoverable", d->discoverable);
      forgo_json_write_kv_str(&w, "default_role", d->default_role);
      forgo_json_write_kv_bool(&w, "user_has_role", member);
      forgo_auth_admin_json_write_links(&w, d);
      forgo_json_write_obj_close(&w);
    }
    forgo_json_write_arr_close(&w);
    forgo_json_write_obj_close(&w);
    ok = num >= 0 && forgo_json_writer_ok(&w);
  }
  free(domains);
  free(roles);
  if (!ok) {
    free(json);
    return NULL;
  }
  return json;
}

static void user_sse_send_domains(SseConn *conn) {
  char *json = user_domains_json(conn->user_id);
  if (json) {
    sse_send_event(conn->fd, "domains", json);
    conn->last_write = time(NULL);
  }
  free(json);
}

static void user_sse_broadcast_domains(void) {
  for (int u = g_sse_count_user - 1; u >= 0; u--)
    user_sse_send_domains(&g_sse_user[u]);
}

static void user_sse_kick(const char *user_id, const char *reason) {
  for (int i = g_sse_count_user - 1; i >= 0; i--) {
    if (strcmp(g_sse_user[i].user_id, user_id) != 0)
      continue;
    char json[256];
    snprintf(json, sizeof(json), "{\"reason\":\"%s\"}", reason);
    sse_send_event(g_sse_user[i].fd, "kick", json);
    g_sse_user[i].last_write = time(NULL);
  }
}

static void user_sse_kick_session(const char *session_id, const char *reason) {
  for (int i = g_sse_count_user - 1; i >= 0; i--) {
    if (g_sse_user[i].session_id[0] == '\0')
      continue;
    if (strcmp(g_sse_user[i].session_id, session_id) != 0)
      continue;
    char json[256];
    snprintf(json, sizeof(json), "{\"reason\":\"%s\"}", reason);
    sse_send_event(g_sse_user[i].fd, "kick", json);
    g_sse_user[i].last_write = time(NULL);
  }
}

static void user_sse_notify_authorization_change(const char *user_id) {
  for (int i = g_sse_count_user - 1; i >= 0; i--) {
    if (strcmp(g_sse_user[i].user_id, user_id) != 0)
      continue;
    char json[256];
    snprintf(json, sizeof(json),
             "{\"user_id\":\"%s\",\"hint\":\"refresh_token\"}", user_id);
    sse_send_event(g_sse_user[i].fd, "authorization_change", json);
    g_sse_user[i].last_write = time(NULL);
  }
}

/* The same list, for a page without a stream */
static void handle_account_domains(ForgoHttpCtx *ctx) {
  const char *uid = validate_user_session_any(ctx);
  char *json = uid ? user_domains_json(uid) : NULL;
  if (json)
    forgo_http_json(ctx, 200, json);
  else
    forgo_http_json(ctx, uid ? 500 : 401,
                    uid ? "{\"error\":\"server_error\"}"
                        : "{\"error\":\"unauthorized\"}");
  free(json);
}

static void handle_account_sse(ForgoHttpCtx *ctx) {
  /* Require user session */
  const char *uid = validate_user_session_any(ctx);
  if (!uid) {
    forgo_http_json(ctx, 401, "{\"error\":\"unauthorized\"}");
    return;
  }

  int theirs = 0;
  for (int i = 0; i < g_sse_count_user; i++)
    theirs += strcmp(g_sse_user[i].user_id, uid) == 0;
  if (g_sse_count_user >= SSE_MAX_CONNS_USER || theirs >= SSE_MAX_CONNS_EACH) {
    forgo_http_json(ctx, 503, "{\"error\":\"too_many_connections\"}");
    return;
  }

  forgo_http_sse_begin(ctx);

  SseConn conn = {.fd = ctx->fd, .last_seq = 0, .last_write = time(NULL)};
  snprintf(conn.user_id, sizeof(conn.user_id), "%s", uid);
  /* Record which session this SSE connection belongs to */
  char sid[128];
  if (request_session(ctx, sid, sizeof(sid)) == 0)
    snprintf(conn.session_id, sizeof(conn.session_id), "%s", sid);
  user_sse_send_domains(&conn);
  g_sse_user[g_sse_count_user++] = conn;
}

/* ========================================================================= */
/*  Invite Status (poll endpoint for invite page)                            */
/* ========================================================================= */

static void handle_invite_status(ForgoHttpCtx *ctx) {
  const char *code = forgo_http_param(ctx, "code");
  if (!code)
    code = "";
  const ForgoAuthStoreInvite *inv = g_store->ops->find_invite(g_store, code);
  if (!inv) {
    forgo_http_json(ctx, 200, "{\"valid\":false,\"reason\":\"deleted\"}");
    return;
  }
  if (inv->used) {
    forgo_http_json(ctx, 200, "{\"valid\":false,\"reason\":\"used\"}");
    return;
  }
  if (inv->expires_at < time(NULL)) {
    forgo_http_json(ctx, 200, "{\"valid\":false,\"reason\":\"expired\"}");
    return;
  }

  /* The page passes ?u=<username> — the username it was loaded with.
     Compare against invite's current state to detect changes. */
  char expected[64];
  {
    const char *_v = forgo_http_query(ctx, "u");
    snprintf(expected, sizeof(expected), "%s", _v ? _v : "");
  }

  if (expected[0]) {
    /* Check if reservation was released first — this takes priority because
       the client needs to unlock the username field before we can consider
       the username "taken" (they can just pick another one). */
    if (!inv->reserved_username[0] ||
        strcmp(inv->reserved_username, expected) != 0) {
      /* Invite no longer claims this username (admin released it).
         Also report if someone already took it. */
      int taken =
          g_store->ops->find_user_by_username(g_store, expected) != NULL;
      char json[128];
      snprintf(json, sizeof(json),
               "{\"valid\":true,\"username_status\":\"released\""
               "%s}",
               taken ? ",\"username_taken\":true" : "");
      forgo_http_json(ctx, 200, json);
      return;
    }

    /* Reservation still active — check if someone registered with it */
    if (g_store->ops->find_user_by_username(g_store, expected)) {
      forgo_http_json(ctx, 200,
                      "{\"valid\":true,\"username_status\":\"taken\"}");
      return;
    }
  }

  forgo_http_json(ctx, 200, "{\"valid\":true}");
}

/* ========================================================================= */
/*  Recovery Code Login Handler                                              */
/* ========================================================================= */

static void handle_recover_get(ForgoHttpCtx *ctx) {
  send_page(ctx, 200, asset_recover_html, NULL, 0, NULL);
}

static void handle_recover_post(ForgoHttpCtx *ctx) {
  char username[64], recovery_code[16];
  {
    const char *_v = forgo_http_body(ctx, "username");
    snprintf(username, sizeof(username), "%s", _v ? _v : "");
  }
  {
    const char *_v = forgo_http_body(ctx, "recovery_code");
    snprintf(recovery_code, sizeof(recovery_code), "%s", _v ? _v : "");
  }

  /* Uppercase the recovery code for case-insensitive matching */
  for (int i = 0; recovery_code[i]; i++) {
    if (recovery_code[i] >= 'a' && recovery_code[i] <= 'z')
      recovery_code[i] -= 32;
  }

  const ForgoAuthStoreUser *user =
      g_store->ops->find_user_by_username(g_store, username);
  if (!user || user->status == FORGO_AUTH_STORE_USER_PENDING ||
      user->status == FORGO_AUTH_STORE_USER_DISABLED) {
    forgo_auth_admin_audit_log(&g_admin, "user.recovery.failed",
                               typed_name(username), "user", "", ctx->client_ip,
                               "reason=user_not_found", 1);
    goto fail;
  }

  if (user->recovery_codes_enc_len == 0) {
    forgo_auth_admin_audit_log(&g_admin, "user.recovery.failed",
                               typed_name(username), "user", "", ctx->client_ip,
                               "reason=no_recovery_codes", 1);
    goto fail;
  }

  /* A copy, as what follows changes the stored user */
  const ForgoAuthStoreUser user_copy = *user;
  user = &user_copy;

  int code_idx = forgo_auth_vault_find_code(&g_vault, user, recovery_code);
  if (code_idx < 0) {
    forgo_auth_admin_audit_log(&g_admin, "user.recovery.failed",
                               typed_name(username), "user", "", ctx->client_ip,
                               "reason=bad_code", 1);
    goto fail;
  }

  /* Take the code, and end all logins with it: whoever made the recovery
     necessary may still be logged in somewhere. Transition to SETUP_REQUIRED — user must re-enroll TOTP */
  if (g_store->ops->use_recovery_code(g_store, user->user_id, code_idx,
                                      FORGO_AUTH_STORE_USER_SETUP_REQUIRED) !=
      0)
    goto fail;

  char session_id[64];
  if (create_user_session_ttl(user->user_id, "recovery", 900, ctx->client_ip,
                              ctx->user_agent, session_id,
                              sizeof(session_id)) != 0) {
    forgo_http_respond(ctx, 500, "text/plain", "Internal Server Error");
    return;
  }

  {
    char detail[256];
    snprintf(detail, sizeof(detail), "method=recovery_code ua=%.180s",
             ctx->user_agent);
    forgo_auth_admin_audit_log(&g_admin, "user.recovery.success", user->user_id,
                               "user", "", ctx->client_ip, detail, 0);
  }

  /* TODO: Redirect to TOTP setup page (Phase E) */
  redirect_with_session(ctx, user->user_id, session_id, 900 /* 15 min */, "/");
  return;

fail:
  http_status_page(ctx, 200, "Recovery Failed",
                   "Invalid username or recovery code.", "/recover",
                   "Try again");
}

/* ========================================================================= */
/*  Account Self-Service Handlers                                            */
/* ========================================================================= */

static void handle_account_display_name_post(ForgoHttpCtx *ctx) {
  const char *user_id = validate_user_session_any(ctx);
  if (!user_id) {
    forgo_http_redirect(ctx, "/login");
    return;
  }
  const ForgoAuthStoreUser *found_user =
      g_store->ops->find_user(g_store, user_id);
  if (!found_user) {
    forgo_http_redirect(ctx, "/login");
    return;
  }
  ForgoAuthStoreUser user_copy = *found_user, *user = &user_copy;

  char display_name[FORGO_AUTH_STORE_MAX_DISPLAY_NAME];
  int name_fits;
  {
    const char *_v = forgo_http_body(ctx, "display_name");
    name_fits = (size_t)snprintf(display_name, sizeof(display_name), "%s",
                                 _v ? _v : "") < sizeof(display_name);
  }

  /* Trim leading/trailing whitespace */
  char *start = display_name;
  while (*start == ' ' || *start == '\t')
    start++;
  char *end = start + strlen(start);
  while (end > start && (end[-1] == ' ' || end[-1] == '\t'))
    end--;
  *end = '\0';

  if (!*start || !name_fits || !forgo_auth_util_is_plain_text(start)) {
    http_status_page(ctx, 200, "Name Not Changed",
                     name_fits ? "Please enter a name of plain characters."
                               : "This name is too long.",
                     "/account", "Back to account");
    return;
  }

  char detail[256];
  snprintf(detail, sizeof(detail), "old=%s", user->display_name);

  if (g_store->ops->set_user_display_name(g_store, user_id, start) != 0) {
    forgo_http_respond(ctx, 500, "text/plain", "Internal Server Error");
    return;
  }

  forgo_auth_admin_audit_log(&g_admin, "user.display_name.changed", user_id,
                             "user", "", ctx->client_ip, detail, 0);
  g_sse_gen_users++;
  sse_buffer_entity(user_id, 0);

  forgo_http_redirect(ctx, "/account");
}

static void handle_account_username_post(ForgoHttpCtx *ctx) {
  const char *user_id = validate_user_session_any(ctx);
  if (!user_id) {
    forgo_http_redirect(ctx, "/login");
    return;
  }
  const ForgoAuthStoreUser *found_user =
      g_store->ops->find_user(g_store, user_id);
  if (!found_user) {
    forgo_http_redirect(ctx, "/login");
    return;
  }
  ForgoAuthStoreUser user_copy = *found_user, *user = &user_copy;

  char username[64]; /* longer than one may be, so none is cut to fit */
  {
    const char *_v = forgo_http_body(ctx, "username");
    snprintf(username, sizeof(username), "%s", _v ? _v : "");
  }

  /* No-op if same */
  if (strcmp(username, user->username) == 0) {
    forgo_http_redirect(ctx, "/account");
    return;
  }

  /* Validate via admin check (format, taken, reserved, blocked) */
  char check_json[512];
  forgo_auth_admin_check_username(&g_admin, username, check_json,
                                  sizeof(check_json));
  char status_str[32];
  forgo_json_find_string(check_json, "status", status_str, sizeof(status_str));

  if (strcmp(status_str, "available") != 0) {
    char reason[128] = "Username unavailable";
    forgo_json_find_string(check_json, "reason", reason, sizeof(reason));
    http_status_page(ctx, 200, "Username Unavailable", reason, "/account",
                     "Back to account");
    return;
  }

  char detail[256];
  snprintf(detail, sizeof(detail), "old=%s new=%s", user->username, username);

  if (g_store->ops->set_user_username(g_store, user_id, username) != 0) {
    forgo_http_respond(ctx, 500, "text/plain", "Internal Server Error");
    return;
  }

  forgo_auth_admin_audit_log(&g_admin, "user.username.changed", user_id, "user",
                             "", ctx->client_ip, detail, 0);
  g_sse_gen_users++;
  sse_buffer_entity(user_id, 0);

  forgo_http_redirect(ctx, "/account");
}

static void handle_account_email_change_post(ForgoHttpCtx *ctx) {
  const char *user_id = validate_user_session_any(ctx);
  if (!user_id) {
    forgo_http_redirect(ctx, "/login");
    return;
  }
  const ForgoAuthStoreUser *found_user =
      g_store->ops->find_user(g_store, user_id);
  if (!found_user) {
    forgo_http_redirect(ctx, "/login");
    return;
  }
  const ForgoAuthStoreUser user_copy = *found_user, *user = &user_copy;

  char email[256];
  {
    const char *_v = forgo_http_body(ctx, "email");
    snprintf(email, sizeof(email), "%s", _v ? _v : "");
  }

  uint8_t new_hash[32];
  if (forgo_auth_vault_email_hash(&g_vault, email, new_hash) != 0) {
    http_status_page(ctx, 200, "Invalid Email", "Please enter a valid email.",
                     "/account", "Back to account");
    return;
  }

  /* Reject if same as current (normalization strips dots, plus-addresses, etc.) */
  if (user->has_email && memcmp(new_hash, user->email_hash, 32) == 0) {
    http_status_page(ctx, 200, "Same Email",
                     "That address normalizes to your current email. "
                     "Plus-tags and dots are ignored for comparison.",
                     "/account", "Back to account");
    return;
  }

  /* Whether another account has it is only said to who gets the code */

  /* Generate OTP bound to user + new email hash */
  char otp[EMAIL_CODE_LEN + 1], purpose[80];
  email_change_purpose(new_hash, purpose);
  int start = can_send_email()
                  ? email_code_start(user_id, purpose, g_vault.change_code, otp)
                  : -1;

  /* Send OTP to the NEW email */
  if (start < 0 || (start == 0 && send_email(FORGO_AUTH_EMAIL_OTP, email,
                                             "Your email change code", otp,
                                             NULL, user) != 0)) {
    http_status_page(ctx, 503, "Please Try Again in a Minute",
                     "The email with your code can't be sent at the moment.",
                     "/account", "Back to account");
    return;
  }
  /* Build hex string of new_hash for hidden field */
  char hash_hex[65];
  for (int i = 0; i < 32; i++) {
    hash_hex[i * 2] = "0123456789abcdef"[new_hash[i] >> 4];
    hash_hex[i * 2 + 1] = "0123456789abcdef"[new_hash[i] & 0x0F];
  }
  hash_hex[64] = '\0';

  /* Mask email for display */
  char masked[256] = "***";
  {
    const char *at = strchr(email, '@');
    if (at && at > email + 1) {
      masked[0] = email[0];
      for (size_t i = 1; i < (size_t)(at - email); i++)
        masked[i] = '*';
      snprintf(masked + (at - email), sizeof(masked) - (size_t)(at - email),
               "%s", at);
    }
  }

  char esc_email[512], esc_masked[512], esc_hash[130];
  html_escape(email, esc_email, sizeof(esc_email));
  html_escape(masked, esc_masked, sizeof(esc_masked));
  html_escape(hash_hex, esc_hash, sizeof(esc_hash));

  ForgoTplVar vars[] = {
      {"masked_email", esc_masked},
      {"email", esc_email},
      {"email_hash", esc_hash},
  };
  send_page(ctx, 200, asset_email_confirm_html, vars, 3, NULL);
}

static void handle_account_email_confirm_post(ForgoHttpCtx *ctx) {
  const char *user_id = validate_user_session_any(ctx);
  if (!user_id) {
    forgo_http_redirect(ctx, "/login");
    return;
  }
  const ForgoAuthStoreUser *found_user =
      g_store->ops->find_user(g_store, user_id);
  if (!found_user) {
    forgo_http_redirect(ctx, "/login");
    return;
  }
  ForgoAuthStoreUser user_copy = *found_user, *user = &user_copy;

  char email[256], hash_hex[130], code[16];
  {
    const char *_v = forgo_http_body(ctx, "email");
    snprintf(email, sizeof(email), "%s", _v ? _v : "");
  }
  {
    const char *_v = forgo_http_body(ctx, "email_hash");
    snprintf(hash_hex, sizeof(hash_hex), "%s", _v ? _v : "");
  }
  {
    const char *_v = forgo_http_body(ctx, "code");
    snprintf(code, sizeof(code), "%s", _v ? _v : "");
  }

  /* Parse hex hash */
  uint8_t new_hash[32];
  if (strlen(hash_hex) != 64) {
    http_status_page(ctx, 200, "Error", "Invalid request.", "/account",
                     "Back to account");
    return;
  }
  for (int i = 0; i < 32; i++) {
    unsigned int b;
    if (sscanf(hash_hex + i * 2, "%2x", &b) != 1) {
      http_status_page(ctx, 200, "Error", "Invalid request.", "/account",
                       "Back to account");
      return;
    }
    new_hash[i] = (uint8_t)b;
  }

  /* Verify hash matches normalized email (prevents form tampering) */
  uint8_t check_hash[32];
  if (forgo_auth_vault_email_hash(&g_vault, email, check_hash) != 0) {
    http_status_page(ctx, 200, "Error", "Invalid email.", "/account",
                     "Back to account");
    return;
  }
  if (memcmp(new_hash, check_hash, 32) != 0) {
    http_status_page(ctx, 200, "Error", "Invalid request.", "/account",
                     "Back to account");
    return;
  }

  /* Verify OTP */
  char purpose[80];
  email_change_purpose(new_hash, purpose);
  if (email_code_check(user_id, purpose, g_vault.change_code, code) != 0) {
    http_status_page(ctx, 200, "Invalid Code",
                     "The code was incorrect or expired.", "/account",
                     "Back to account");
    return;
  }

  /* Re-check uniqueness (race guard) */
  const ForgoAuthStoreUser *dup =
      g_store->ops->find_user_by_email_hash(g_store, new_hash);
  if (dup && strcmp(dup->user_id, user_id) != 0) {
    http_status_page(ctx, 200, "Email Unavailable",
                     "This email was claimed by another account.", "/account",
                     "Back to account");
    return;
  }

  /* Send security alert to OLD email */
  if (user->has_email && user->email_enc_len > 0) {
    char old_email[256];
    forgo_auth_vault_get_email(&g_vault, user, old_email);
    if (old_email[0]) {
      send_email(FORGO_AUTH_EMAIL_SECURITY_ALERT, old_email,
                 "Your email address was changed", NULL, NULL, user);
    }
  }

  /* Update email fields */
  user->email_verified = 1;

  if (forgo_auth_vault_set_email(&g_vault, user, email) != 0 ||
      g_store->ops->set_user_email(g_store, user) != 0) {
    forgo_http_respond(ctx, 500, "text/plain", "Internal Server Error");
    return;
  }

  /* Status transition, unless it changed meanwhile */
  int next = user->totp_secret_enc_len > 0
                 ? FORGO_AUTH_STORE_USER_ACTIVE
                 : FORGO_AUTH_STORE_USER_SETUP_REQUIRED;
  g_store->ops->set_user_status(g_store, user_id,
                                FORGO_AUTH_STORE_USER_EMAIL_UNVERIFIED, next);

  forgo_auth_admin_audit_log(&g_admin, "user.email.changed", user_id, "user",
                             "", ctx->client_ip, "", 0);
  g_sse_gen_users++;
  sse_buffer_entity(user_id, 0);

  forgo_http_redirect(ctx, "/account");
}

static void handle_account_get(ForgoHttpCtx *ctx) {
  const char *user_id = validate_user_session_any(ctx);
  if (!user_id) {
    forgo_http_redirect(ctx, "/login");
    return;
  }

  const ForgoAuthStoreUser *user = g_store->ops->find_user(g_store, user_id);
  if (!user) {
    forgo_http_redirect(ctx, "/login");
    return;
  }

  int has_totp = user->totp_secret_enc_len > 0;
  int has_recovery = user->recovery_codes_enc_len > 0;
  int codes_remaining = 0;
  if (has_recovery) {
    for (int i = 0; i < FORGO_AUTH_VAULT_CODES; i++) {
      if (!(user->recovery_used_mask & (1 << i)))
        codes_remaining++;
    }
  }

  /* Build content body for the account template */
  char content[12288];
  char *cp = content;
  size_t crem = sizeof(content);
  int n;

  /* ── Overview section ── */
  char esc_acct_username[128], esc_acct_display[256];
  html_escape(user->username, esc_acct_username, sizeof(esc_acct_username));
  html_escape(user->display_name, esc_acct_display, sizeof(esc_acct_display));

  /* Decrypt email for display */
  char acct_email[256];
  forgo_auth_vault_get_email(&g_vault, user, acct_email);
  /* Mask email for display */
  char acct_masked[256] = "";
  if (acct_email[0]) {
    const char *at = strchr(acct_email, '@');
    if (at && at > acct_email + 1) {
      acct_masked[0] = acct_email[0];
      for (size_t i = 1; i < (size_t)(at - acct_email); i++)
        acct_masked[i] = '*';
      snprintf(acct_masked + (at - acct_email),
               sizeof(acct_masked) - (size_t)(at - acct_email), "%s", at);
    } else {
      snprintf(acct_masked, sizeof(acct_masked), "***");
    }
  }
  char esc_acct_masked[512];
  html_escape(acct_masked, esc_acct_masked, sizeof(esc_acct_masked));

  /* Banners */
  char banners[1024] = "";
  {
    char *bp = banners;
    size_t brem = sizeof(banners);
    if (user->status == FORGO_AUTH_STORE_USER_EMAIL_UNVERIFIED) {
      int bn =
          snprintf(bp, brem,
                   "<div class=\"acct-banner warn\">"
                   "Your email is not verified. "
                   "<form method=\"POST\" action=\"/account/email/resend\" "
                   "style=\"display:inline\">"
                   "<button type=\"submit\" class=\"link\">Resend verification "
                   "email</button></form></div>");
      bp += bn;
      brem -= (size_t)bn;
    }
    if (!has_totp) {
      snprintf(bp, brem,
               "<div class=\"acct-banner info\">"
               "<a href=\"/account/totp/setup\">Set up an authenticator</a> "
               "for faster, more secure sign-ins.</div>");
    }
  }

  n = snprintf(
      cp, crem,
      "<section class=\"tab-panel active\" id=\"overview\">"
      "%s"
      "<div class=\"acct-grid\">"
      /* Display Name */
      "<div class=\"acct-field\">"
      "<label class=\"acct-label\">Display Name</label>"
      "<form method=\"POST\" action=\"/account/display-name\" "
      "class=\"form-inline\">"
      "<forgo-input type=\"text\" name=\"display_name\" value=\"%s\" "
      "required></forgo-input>"
      "<button type=\"submit\" class=\"btn-primary btn-sm\">Save</button>"
      "</form></div>"
      /* Username */
      "<div class=\"acct-field\">"
      "<label class=\"acct-label\">Username</label>"
      "<form method=\"POST\" action=\"/account/username\" "
      "class=\"form-inline\">"
      "<span class=\"text-muted\">@</span>"
      "<forgo-input type=\"text\" name=\"username\" id=\"username-input\" "
      "value=\"%s\" required pattern=\"[a-z][a-z0-9_]{0,31}\"></forgo-input>"
      "<button type=\"submit\" id=\"username-submit\" "
      "class=\"btn-primary btn-sm\">Save</button>"
      "</form>"
      "<div id=\"username-status\" class=\"text-xs mt-1\"></div>"
      "<div id=\"username-warning\" class=\"text-xs mt-1\" "
      "style=\"color:var(--warn);display:none\">"
      "Warning: Your current username @%s will become immediately "
      "available to others.</div>"
      "</div>"
      /* Email */
      "<div class=\"acct-field\">"
      "<label class=\"acct-label\">Email</label>"
      "<div class=\"acct-email-row\">%s %s</div>"
      "<form method=\"POST\" action=\"/account/email/change\" "
      "class=\"form-inline mt-2\">"
      "<forgo-input type=\"email\" name=\"email\" placeholder=\"New email\" "
      "required></forgo-input>"
      "<button type=\"submit\" class=\"btn-primary btn-sm\">"
      "Change</button>"
      "</form></div>"
      "</div>"
      "</section>",
      banners, esc_acct_display, esc_acct_username, esc_acct_username,
      acct_masked[0] ? esc_acct_masked
                     : "<span class=\"text-muted\">Not set</span>",
      user->email_verified ? "<span class=\"badge badge-ok\">Verified</span>"
      : user->has_email ? "<span class=\"badge badge-warn\">Unverified</span>"
                        : "");
  cp += n;
  crem -= (size_t)n;

  /* ── Products / Explore section (SSE-populated) ── */
  n = snprintf(
      cp, crem,
      "<section class=\"tab-panel\" id=\"domains\">"
      "<h2>Your Products</h2>"
      "<div class=\"user-products domains-live\">"
      "<div class=\"empty\">Loading\xe2\x80\xa6</div></div>"
      "<h2 class=\"mt-8 explore-heading\" style=\"display:none\">Explore</h2>"
      "<div class=\"explore-domains\"></div>"
      "</section>");
  cp += n;
  crem -= (size_t)n;

  /* ── Security section ── */
  snprintf(
      cp, crem,
      "<section class=\"tab-panel\" id=\"security\">"
      "<div class=\"acct-grid\">"
      "<div class=\"acct-field\">"
      "<label class=\"acct-label\">Authenticator</label>"
      "<div class=\"flex items-center gap-2\">"
      "<span class=\"badge %s\">%s</span>"
      "<a href=\"/account/totp/setup\" class=\"text-sm\">%s</a>"
      "</div></div>"
      "<div class=\"acct-field\">"
      "<label class=\"acct-label\">Email Verification</label>"
      "<div class=\"flex items-center gap-2\">"
      "<span class=\"badge %s\">%s</span>%s"
      "</div></div>"
      "<div class=\"acct-field\">"
      "<label class=\"acct-label\">Recovery Codes</label>"
      "<span class=\"text-muted text-sm\">%s</span>"
      "</div>"
      "</div>"
      "<div class=\"acct-danger-zone\">"
      "<label class=\"acct-label\">Danger Zone</label>"
      "<form method=\"POST\" action=\"/account/delete\">"
      "<button type=\"submit\" class=\"btn-danger btn-sm\" "
      "data-action=\"acct-delete\">Delete Account</button></form>"
      "</div>"
      "</section>",
      /* Authenticator: badge class, status text, action text */
      has_totp ? "badge-ok" : "badge-muted",
      has_totp ? "Enabled" : "Not configured", has_totp ? "Change" : "Set up",
      /* Email: badge class, status text, action html */
      user->email_verified ? "badge-ok"
      : user->has_email    ? "badge-warn"
                           : "badge-muted",
      user->email_verified ? "Verified"
      : user->has_email    ? "Unverified"
                           : "Not set",
      user->has_email && !user->email_verified
          ? "<form method=\"POST\" action=\"/account/email/resend\" "
            "style=\"display:inline\"><button type=\"submit\" "
            "class=\"link text-sm\">Resend</button></form>"
          : "",
      /* Recovery */
      has_recovery ? (codes_remaining > 3
                          ? "codes available"
                          : (codes_remaining > 0 ? "running low" : "all used"))
                   : "Not generated");

  /* Inject content into template */
  ForgoTplVar acct_vars[] = {{"content", content}};
  send_page(ctx, 200, asset_account_html, acct_vars, 1, NULL);
}

/* ── Join domain (self-service role assignment) ── */
static void handle_account_domain_join(ForgoHttpCtx *ctx) {
  const char *user_id = validate_user_session_any(ctx);
  if (!user_id) {
    forgo_http_json(ctx, 401, "{\"error\":\"unauthorized\"}");
    return;
  }

  const char *domain_id = forgo_http_param(ctx, "id");
  if (!domain_id || !domain_id[0]) {
    forgo_http_json(ctx, 400, "{\"error\":\"missing_domain_id\"}");
    return;
  }

  /* Domain must exist in store */
  const ForgoAuthStoreDomain *sd =
      g_store->ops->find_domain(g_store, domain_id);
  if (!sd) {
    forgo_http_json(ctx, 404, "{\"error\":\"domain_not_found\"}");
    return;
  }

  /* Domain must be discoverable */
  if (!sd->discoverable) {
    forgo_http_json(ctx, 403, "{\"error\":\"domain_not_discoverable\"}");
    return;
  }

  /* Domain must have a default_role */
  if (!sd->default_role[0] ||
      !forgo_auth_store_find_role(sd, sd->default_role)) {
    forgo_http_json(ctx, 400, "{\"error\":\"no_default_role\"}");
    return;
  }

  /* Check user doesn't already have a role in this domain */
  ForgoAuthStoreUserRole given[64];
  int n =
      g_store->ops->list_user_roles(g_store, user_id, sd->domain_id, given, 64);
  for (int i = 0; i < n; i++)
    if (forgo_auth_store_find_role(sd, given[i].role_name)) {
      forgo_http_json(ctx, 409, "{\"error\":\"already_member\"}");
      return;
    }

  /* Assign default role */
  int rc = n < 0 ? -1
                 : g_store->ops->add_user_role(g_store, user_id, sd->domain_id,
                                               sd->default_role);
  if (rc != 0) {
    forgo_http_json(ctx, 500, "{\"error\":\"role_assignment_failed\"}");
    return;
  }

  forgo_auth_admin_audit_log(&g_admin, "user.domain.joined", user_id, "user",
                             domain_id, ctx->client_ip, "", 0);

  /* Trigger SSE refresh so account page updates immediately */
  g_sse_gen_domains++;

  forgo_http_json(ctx, 200, "{\"ok\":true}");
}

static void handle_account_delete(ForgoHttpCtx *ctx) {
  const char *user_id = validate_user_session_any(ctx);
  if (!user_id) {
    forgo_http_redirect(ctx, "/login");
    return;
  }

  /* Prevent @admin self-deletion */
  const ForgoAuthStoreUser *del_user =
      g_store->ops->find_user(g_store, user_id);
  if (del_user && strcmp(del_user->username, "admin") == 0) {
    forgo_http_json(ctx, 403, "{\"error\":\"cannot_delete_admin\"}");
    return;
  }

  /* Remove user, with their sessions, tokens and roles */
  if (g_store->ops->remove_user(g_store, user_id) != 0) {
    http_status_page(ctx, 500, "Account Not Deleted",
                     "Something went wrong. Please try again.", "/account",
                     "Back to account");
    return;
  }
  g_sse_session_overflow = 1;
  g_sse_gen_sessions++;

  forgo_auth_admin_audit_log(&g_admin, "user.self_deleted", user_id, "user", "",
                             ctx->client_ip, "", 0);

  {
    char clear_hdr[256];
    snprintf(clear_hdr, sizeof(clear_hdr),
             "Set-Cookie: forgo_sid=; HttpOnly; SameSite=Lax; Path=/; "
             "Max-Age=0%s\r\n",
             secure_flag());
    http_status_page_with_headers(ctx, 200, clear_hdr, "Account Deleted",
                                  "Your account has been permanently deleted.",
                                  "/login", "Sign in");
  }
}

static void handle_kicked(ForgoHttpCtx *ctx) {
  char reason[32];
  {
    const char *_v = forgo_http_query(ctx, "reason");
    snprintf(reason, sizeof(reason), "%s", _v ? _v : "");
  }

  const char *title, *body;
  if (strcmp(reason, "deleted") == 0) {
    title = "Account Deleted";
    body = "This account has been deleted by an administrator.";
  } else if (strcmp(reason, "disabled") == 0) {
    title = "Account Disabled";
    body = "Your account has been disabled by an administrator.";
  } else if (strcmp(reason, "session_revoked") == 0) {
    title = "Session Revoked";
    body = "Your session was revoked by an administrator.";
  } else {
    title = "Signed Out";
    body = "You have been signed out.";
  }

  {
    char clear_hdr[256];
    snprintf(clear_hdr, sizeof(clear_hdr),
             "Set-Cookie: forgo_sid=; HttpOnly; SameSite=Lax; Path=/; "
             "Max-Age=0%s\r\n",
             secure_flag());
    http_status_page_with_headers(ctx, 200, clear_hdr, title, body, "/login",
                                  "Sign in");
  }
}

static void handle_account_email_verify(ForgoHttpCtx *ctx) {
  char token[512];
  {
    const char *_v = forgo_http_query(ctx, "token");
    snprintf(token, sizeof(token), "%s", _v ? _v : "");
  }

  if (!token[0]) {
    forgo_http_respond(ctx, 400, "text/plain", "Missing token");
    return;
  }

  /*
   * The token is self-contained (HMAC-signed with user_id, purpose, expiry,
   * and email_hash). We do a two-pass validation:
   *   1. Decode the token to extract user_id (without full HMAC check)
   *   2. Look up the user to get their email_hash
   *   3. Validate the full token (HMAC check against email_hash)
   *
   * This allows verification links to work without a session — the HMAC
   * binding to the email_hash is the proof of authenticity.
   */

  /* First pass: extract user_id by decoding base64url prefix */
  uint8_t decoded[512];
  size_t dlen = forgo_base64url_decode(token, decoded, sizeof(decoded) - 1);
  if (dlen == 0) {
    goto invalid;
  }
  decoded[dlen] = '\0';
  char *colon = strchr((char *)decoded, ':');
  if (!colon) {
    goto invalid;
  }
  *colon = '\0';
  char token_uid[128];
  snprintf(token_uid, sizeof(token_uid), "%s", (char *)decoded);

  /* Look up user */
  const ForgoAuthStoreUser *found_user =
      g_store->ops->find_user(g_store, token_uid);
  if (!found_user || !found_user->has_email) {
    goto invalid;
  }
  ForgoAuthStoreUser user_copy = *found_user, *user = &user_copy;

  /* Full validation: HMAC check against user's email_hash */
  char validated_uid[128];
  if (forgo_auth_email_token_validate(token, "verify", user->email_hash,
                                      g_vault.verify_link, validated_uid,
                                      sizeof(validated_uid)) != 0) {
    goto invalid;
  }

  /* Mark email as verified, if it's still the one the link was sent to, and
     no other account has verified it */
  if (g_store->ops->set_email_verified(g_store, token_uid, user->email_hash,
                                       1) != 0)
    goto invalid;

  /* Transition status, unless it changed meanwhile */
  int next = user->totp_secret_enc_len > 0
                 ? FORGO_AUTH_STORE_USER_ACTIVE
                 : FORGO_AUTH_STORE_USER_SETUP_REQUIRED;
  g_store->ops->set_user_status(g_store, token_uid,
                                FORGO_AUTH_STORE_USER_EMAIL_UNVERIFIED, next);
  if (user->status == FORGO_AUTH_STORE_USER_EMAIL_UNVERIFIED)
    user->status = next;

  forgo_auth_admin_audit_log(&g_admin, "user.email_verified", token_uid, "user",
                             "", ctx->client_ip, "", 0);
  g_sse_gen_stats++;
  sse_buffer_entity(token_uid, 0);
  g_sse_gen_users++;

  /* Determine next step — pass username as hint so login can prefill */
  char next_link[256];
  const char *next_text;
  snprintf(next_link, sizeof(next_link), "/login?hint=%s", user->username);
  if (user->status == FORGO_AUTH_STORE_USER_SETUP_REQUIRED) {
    next_text = "Continue to sign in and set up your authenticator";
  } else {
    next_text = "Continue to sign in";
  }

  ForgoTplVar ev_vars[] = {
      {"next_link", next_link},
      {"next_text", next_text},
  };
  send_page(ctx, 200, asset_email_verified_html, ev_vars, 2, NULL);
  return;

invalid:
  http_status_page(ctx, 200, "Verification Failed",
                   "This link is invalid or has expired.", "/login", "Sign in");
}

static void handle_account_email_resend(ForgoHttpCtx *ctx) {
  const char *user_id = validate_user_session_any(ctx);
  if (!user_id) {
    forgo_http_redirect(ctx, "/login");
    return;
  }

  const ForgoAuthStoreUser *user = g_store->ops->find_user(g_store, user_id);
  if (!user || !user->has_email) {
    forgo_http_redirect(ctx, "/account");
    return;
  }

  /* Decrypt email */
  char email[256];
  forgo_auth_vault_get_email(&g_vault, user, email);

  if (!email[0]) {
    forgo_http_redirect(ctx, "/account");
    return;
  }

  int rc = send_verification_email(user, email);
  http_status_page(ctx, rc < 0 ? 503 : 200,
                   rc < 0 ? "Please Try Again in a Minute"
                          : "Verification Email Sent",
                   rc < 0   ? "The email can't be sent at the moment."
                   : rc > 0 ? "It was sent less than a minute ago. Check your "
                              "inbox for a verification link."
                            : "Check your inbox for a verification link.",
                   "/account", "Back to account");
}

/* ========================================================================= */
/*  forgo_http route handlers                                                */
/* ========================================================================= */

/* New route handlers */

static void handle_me(ForgoHttpCtx *ctx) {
  int is_admin = has_admin_session(ctx);
  int is_user = 0;
  char uname[64] = "";
  const char *uid = validate_user_session_any(ctx);
  if (uid) {
    is_user = 1;
    const ForgoAuthStoreUser *u = g_store->ops->find_user(g_store, uid);
    if (u)
      snprintf(uname, sizeof(uname), "%s", u->username);
  }
  char json[256];
  ForgoJsonWriter mw;
  forgo_json_writer_init(&mw, json, sizeof(json));
  forgo_json_write_obj_open(&mw);
  forgo_json_write_kv_bool(&mw, "is_admin", is_admin);
  forgo_json_write_kv_bool(&mw, "is_user", is_user);
  forgo_json_write_kv_str(&mw, "username", uname);
  forgo_json_write_obj_close(&mw);
  forgo_http_json(ctx, 200, json);
}

static void handle_root(ForgoHttpCtx *ctx) {
  if (has_admin_session(ctx))
    forgo_http_redirect(ctx, "/admin/");
  else if (validate_user_session_any(ctx))
    forgo_http_redirect(ctx, "/account");
  else
    forgo_http_redirect(ctx, "/login");
}

static void handle_components_showcase(ForgoHttpCtx *ctx) {
  if (serve_static_asset(ctx, "/components") != 0)
    forgo_http_respond(ctx, 200, "text/html; charset=utf-8",
                       (const char *)asset_components_showcase_html);
}

/* Dev hot reload: return newest mtime across web assets directory */
static time_t g_newest_asset;

static int note_asset_time(const char *path, const struct stat *st, int type,
                           struct FTW *ftw) {
  (void)path;
  (void)ftw;
  if (type == FTW_F && st->st_mtime > g_newest_asset)
    g_newest_asset = st->st_mtime;
  return 0;
}

static void handle_dev_change(ForgoHttpCtx *ctx) {
  if (!g_dev_assets_path) {
    forgo_http_json(ctx, 404, "{\"error\":\"not in dev mode\"}");
    return;
  }
  g_newest_asset = 0;
  nftw(g_dev_assets_path, note_asset_time, 8, FTW_PHYS);
  char json[64];
  snprintf(json, sizeof(json), "{\"mtime\":%ld}", (long)g_newest_asset);
  forgo_http_json(ctx, 200, json);
}

static void handle_static(ForgoHttpCtx *ctx) {
  char url_path[1024];
  snprintf(url_path, sizeof(url_path), "/static/%s",
           forgo_http_param(ctx, "file"));
  if (serve_static_asset(ctx, url_path) != 0)
    forgo_http_respond(ctx, 404, "text/plain", "Not Found");
}

static void handle_options(ForgoHttpCtx *ctx) {
  /* CORS tightening: admin/API routes use restricted headers */
  if (strncmp(ctx->path, "/admin", 6) == 0 ||
      strncmp(ctx->path, "/api/v1/", 8) == 0)
    ctx->_default_headers = g_admin_headers;
  forgo_http_respond(ctx, 204, "text/plain", "");
}

static void handle_not_found(ForgoHttpCtx *ctx) {
  /* Nested static files (e.g. /static/components/base.js) — try dev then embedded */
  if (strncmp(ctx->path, "/static/", 8) == 0 &&
      strcmp(ctx->method, "GET") == 0) {
    if (g_dev_assets_path && !strstr(ctx->path, "..")) {
      /* In dev mode, serve directly from disk */
      const char *rel = ctx->path + 8; /* skip "/static/" */
      char fpath[1024];
      snprintf(fpath, sizeof(fpath), "%s/%s", g_dev_assets_path, rel);
      int fd = open(fpath, O_RDONLY);
      if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
          char *buf = malloc((size_t)st.st_size + 1);
          if (buf) {
            ssize_t n = read(fd, buf, (size_t)st.st_size);
            close(fd);
            if (n > 0) {
              buf[n] = '\0';
              forgo_http_respond(ctx, 200, content_type_for_ext(fpath), buf);
              free(buf);
              return;
            }
            free(buf);
          } else {
            close(fd);
          }
        } else {
          close(fd);
        }
      }
    }
    if (serve_static_asset(ctx, ctx->path) == 0)
      return;
  }
  /* Admin SPA catch-all */
  if (strncmp(ctx->path, "/admin", 6) == 0 && strcmp(ctx->method, "GET") == 0) {
    handle_admin_page(ctx);
    return;
  }
  /* Account SPA catch-all */
  if (strncmp(ctx->path, "/account/", 9) == 0 &&
      strcmp(ctx->method, "GET") == 0) {
    handle_account_get(ctx);
    return;
  }
  forgo_http_respond(ctx, 404, "application/json", "{\"error\":\"not_found\"}");
}

static void handle_api_health(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int status = forgo_auth_admin_health(json, sizeof(json));
  forgo_http_json(ctx, status, json);
}

static void handle_api_ready(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int status = forgo_auth_admin_ready(&g_admin, json, sizeof(json));
  forgo_http_json(ctx, status, json);
}

/* -- Middleware: require admin auth (session cookie or Bearer token) ------- */

static void mw_require_admin(ForgoHttpCtx *ctx, ForgoHttpHandler next) {
  /* Try session cookie first */
  if (!has_admin_session(ctx)) {
    /* Fall back to Bearer token */
    char token[256];
    if (parse_bearer_token(ctx->auth_header ? ctx->auth_header : "", token,
                           sizeof(token)) != 0 ||
        verify_admin_bearer(token) != 0) {
      forgo_http_error(ctx, 401, "unauthorized");
      return;
    }
  }
  /* CORS tightening: admin routes use restricted headers (no wildcard CORS) */
  ctx->_default_headers = g_admin_headers;
  /* Resolve admin actor: prefer user_id if admin also has a user session */
  const char *uid = validate_user_session(ctx);
  ctx->user_data = (void *)(uid ? uid : "admin");
  /* Half of a request isn't one that wants less */
  if (strncmp(ctx->path, "/api/", 5) == 0 && ctx->body && *ctx->body &&
      !forgo_json_is_object(ctx->body)) {
    forgo_http_error(ctx, 400, "the body isn't a JSON object");
    return;
  }
  next(ctx);
}

/* -- Helper: parse standard list query params ----------------------------- */

#define LIST_LIMIT_MAX 250

static ForgoAuthStoreListQuery parse_list_query(ForgoHttpCtx *ctx) {
  const char *dir = forgo_http_query(ctx, "dir");
  int limit = forgo_http_query_int(ctx, "limit", 50);
  int offset = forgo_http_query_int(ctx, "offset", 0);
  if (limit < 1)
    limit = 50;
  if (limit > LIST_LIMIT_MAX)
    limit = LIST_LIMIT_MAX;
  return (ForgoAuthStoreListQuery){
      .offset = offset > 0 ? offset : 0,
      .limit = limit,
      .sort_col = forgo_http_query(ctx, "sort"),
      .sort_dir = (dir && dir[0] == 'd') ? FORGO_AUTH_STORE_SORT_DESC
                                         : FORGO_AUTH_STORE_SORT_ASC,
      .search = forgo_http_query(ctx, "q"),
      .status_filter = -1,
      .status_csv = forgo_http_query(ctx, "status"),
  };
}

/* Room for a list of so many records in JSON: a character takes up to six, and
   each field has a name. Memory that isn't written to isn't used. */
static char *list_json_alloc(int limit, size_t record, size_t *out_cap) {
  *out_cap = (size_t)limit * (6 * record + 1024) + FORGO_AUTH_ADMIN_MAX_JSON;
  return malloc(*out_cap);
}

/* -- Helper: audit log + SSE notification --------------------------------- */

#define NOTIFY_STATS 0x01
#define NOTIFY_USERS 0x02
#define NOTIFY_SESSIONS 0x04
#define NOTIFY_APPS 0x08

static void audit_notify(const char *event, const char *actor,
                         const char *actor_type, const char *target,
                         const char *ip, const char *detail, int severity,
                         int flags, int entity_action) {
  if (event && *event)
    forgo_auth_admin_audit_log(&g_admin, event, actor, actor_type, target, ip,
                               detail, severity);
  if (flags & NOTIFY_STATS)
    g_sse_gen_stats++;
  if (flags & NOTIFY_USERS) {
    if (target && *target)
      sse_buffer_entity(target, entity_action);
    g_sse_gen_users++;
  }
  if (flags & NOTIFY_SESSIONS)
    g_sse_gen_sessions++;
  if (flags & NOTIFY_APPS)
    g_sse_gen_domains++;
}

/* -- Client handlers ------------------------------------------------------ */

static void handle_list_clients(ForgoHttpCtx *ctx) {
  ForgoAuthStoreListQuery lq = parse_list_query(ctx);
  size_t cap;
  char *json = list_json_alloc(lq.limit, sizeof(ForgoAuthStoreClient), &cap);
  if (!json) {
    forgo_http_error(ctx, 500, "out of memory");
    return;
  }
  int s = forgo_auth_admin_list_clients(&g_admin, &lq, json, cap);
  forgo_http_json(ctx, s, json);
  free(json);
}

static void handle_create_client(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s =
      forgo_auth_admin_create_client(&g_admin, ctx->body, json, sizeof(json));
  if (s < 300)
    audit_notify("admin.client.created", actor, "admin", "", ctx->client_ip, "",
                 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_get_client(ForgoHttpCtx *ctx) {
  const char *id = forgo_http_param(ctx, "id");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s =
      forgo_auth_admin_get_client(&g_admin, id ? id : "", json, sizeof(json));
  forgo_http_json(ctx, s, json);
}

static void handle_update_client(ForgoHttpCtx *ctx) {
  const char *id = forgo_http_param(ctx, "id");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_update_client(&g_admin, id ? id : "", ctx->body,
                                         json, sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_delete_client(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  const char *id = forgo_http_param(ctx, "id");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_delete_client(&g_admin, id ? id : "", json,
                                         sizeof(json));
  if (s < 300)
    audit_notify("admin.client.deleted", actor, "admin", id ? id : "",
                 ctx->client_ip, "", 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

/* -- Scope handlers ------------------------------------------------------- */

static void handle_list_scopes(ForgoHttpCtx *ctx) {
  const char *domain_id = forgo_http_query(ctx, "domain_id");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_list_scopes(&g_admin, domain_id ? domain_id : "",
                                       json, sizeof(json));
  forgo_http_json(ctx, s, json);
}

static void handle_create_scope(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s =
      forgo_auth_admin_create_scope(&g_admin, ctx->body, json, sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_delete_scope(ForgoHttpCtx *ctx) {
  const char *name = forgo_http_param(ctx, "name");
  const char *domain_id = forgo_http_query(ctx, "domain_id");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_delete_scope(&g_admin, domain_id ? domain_id : "",
                                        name ? name : "", json, sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

/* -- Role handlers -------------------------------------------------------- */

static void handle_list_roles(ForgoHttpCtx *ctx) {
  const char *domain_id = forgo_http_query(ctx, "domain_id");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_list_roles(&g_admin, domain_id ? domain_id : "",
                                      json, sizeof(json));
  forgo_http_json(ctx, s, json);
}

static void handle_create_role(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_create_role(&g_admin, ctx->body, json, sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_update_role(ForgoHttpCtx *ctx) {
  const char *name = forgo_http_param(ctx, "name");
  const char *domain_id = forgo_http_query(ctx, "domain_id");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_update_role(&g_admin, domain_id ? domain_id : "",
                                       name ? name : "", ctx->body, json,
                                       sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_delete_role(ForgoHttpCtx *ctx) {
  const char *name = forgo_http_param(ctx, "name");
  const char *domain_id = forgo_http_query(ctx, "domain_id");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_delete_role(&g_admin, domain_id ? domain_id : "",
                                       name ? name : "", json, sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

/* -- User handlers -------------------------------------------------------- */

static void handle_list_users(ForgoHttpCtx *ctx) {
  ForgoAuthStoreListQuery lq = parse_list_query(ctx);
  size_t cap;
  char *json = list_json_alloc(lq.limit, sizeof(ForgoAuthStoreUser), &cap);
  if (!json) {
    forgo_http_error(ctx, 500, "out of memory");
    return;
  }
  int s = forgo_auth_admin_list_users(&g_admin, &lq, json, cap);
  forgo_http_json(ctx, s, json);
  free(json);
}

static void handle_create_user(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_create_user(&g_admin, ctx->body, json, sizeof(json));
  if (s < 300) {
    char uid[FORGO_AUTH_STORE_MAX_ID] = {0};
    forgo_json_find_string(json, "user_id", uid, sizeof(uid));
    audit_notify("admin.user.created", actor, "admin", uid, ctx->client_ip, "",
                 0, NOTIFY_STATS | NOTIFY_USERS, 1);
  }
  forgo_http_json(ctx, s, json);
}

static void handle_resolve_users(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  char ids_raw[4096];
  const char *ids = forgo_http_query(ctx, "ids");
  if (ids) {
    snprintf(ids_raw, sizeof(ids_raw), "%s", ids);
  } else {
    ids_raw[0] = '\0';
  }
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, sizeof(json));
  forgo_json_write_obj_open(&w);
  forgo_json_write_key(&w, "users");
  forgo_json_write_obj_open(&w);
  if (ids_raw[0]) {
    int count = 0;
    char *saveptr = NULL;
    char *tok = strtok_r(ids_raw, ",", &saveptr);
    while (tok && count < 100) {
      const ForgoAuthStoreUser *u = g_store->ops->find_user(g_store, tok);
      if (u) {
        forgo_json_write_key(&w, tok);
        forgo_json_write_obj_open(&w);
        forgo_json_write_kv_str(&w, "username", u->username);
        forgo_json_write_kv_str(&w, "display_name", u->display_name);
        forgo_json_write_obj_close(&w);
      }
      count++;
      tok = strtok_r(NULL, ",", &saveptr);
    }
  }
  forgo_json_write_obj_close(&w);
  forgo_json_write_obj_close(&w);
  forgo_http_json(ctx, 200, json);
}

static void handle_get_user(ForgoHttpCtx *ctx) {
  const char *id = forgo_http_param(ctx, "id");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_get_user(&g_admin, id ? id : "", json, sizeof(json));
  forgo_http_json(ctx, s, json);
}

static void handle_update_user(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  const char *id = forgo_http_param(ctx, "id");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_update_user(&g_admin, id ? id : "", ctx->body, json,
                                       sizeof(json));
  if (s < 300) {
    int new_status = -1;
    forgo_json_find_int(ctx->body, "status", &new_status);
    if (new_status == FORGO_AUTH_STORE_USER_DISABLED && id)
      user_sse_kick(id, "disabled");
    /* Build detail string of changed fields */
    char detail[256] = "";
    char *dp = detail;
    size_t drem = sizeof(detail);
    char tmp[128];
    if (forgo_json_find_string(ctx->body, "display_name", tmp, sizeof(tmp)) ==
            0 &&
        tmp[0]) {
      int dn = snprintf(dp, drem, "display_name ");
      dp += dn;
      drem -= (size_t)dn;
    }
    if (forgo_json_find_int(ctx->body, "status", &new_status) == 0) {
      int dn = snprintf(dp, drem, "status=%d ", new_status);
      dp += dn;
      drem -= (size_t)dn;
    }
    const char *ev = forgo_json_find(ctx->body, "email_verified");
    if (ev) {
      int dn =
          snprintf(dp, drem, "email_verified=%d ", *ev == 't' || *ev == '1');
      dp += dn;
      drem -= (size_t)dn;
    }
    if (forgo_json_find_string(ctx->body, "username", tmp, sizeof(tmp)) == 0 &&
        tmp[0]) {
      int dn = snprintf(dp, drem, "username ");
      dp += dn;
      drem -= (size_t)dn;
    }
    if (forgo_json_find_string(ctx->body, "email", tmp, sizeof(tmp)) == 0 &&
        tmp[0]) {
      snprintf(dp, drem, "email ");
    }
    audit_notify("admin.user.updated", actor, "admin", id ? id : "",
                 ctx->client_ip, detail, 0, NOTIFY_STATS | NOTIFY_USERS, 0);
  }
  forgo_http_json(ctx, s, json);
}

static void handle_delete_user(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  const char *id = forgo_http_param(ctx, "id");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s =
      forgo_auth_admin_delete_user(&g_admin, id ? id : "", json, sizeof(json));
  if (s < 300) {
    if (id)
      user_sse_kick(id, "deleted");
    audit_notify("admin.user.deleted", actor, "admin", id ? id : "",
                 ctx->client_ip, "", 0, NOTIFY_STATS | NOTIFY_USERS, 2);
  }
  forgo_http_json(ctx, s, json);
}

static void handle_send_verification(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  const char *uid = forgo_http_param(ctx, "id");
  if (!uid)
    uid = "";
  const ForgoAuthStoreUser *u = g_store->ops->find_user(g_store, uid);
  if (!u || !u->has_email) {
    forgo_http_json(ctx, 400, "{\"error\":\"user not found or has no email\"}");
    return;
  }
  /* Decrypt email */
  char email[256];
  forgo_auth_vault_get_email(&g_vault, u, email);
  if (!email[0]) {
    forgo_http_json(ctx, 500, "{\"error\":\"could not decrypt email\"}");
    return;
  }
  int rc = send_verification_email(u, email);
  if (rc != 0) {
    forgo_http_json(ctx, rc > 0 ? 429 : 503,
                    rc > 0 ? "{\"error\":\"sent less than a minute ago\"}"
                           : "{\"error\":\"the email can't be sent now\"}");
    return;
  }
  audit_notify("admin.verification_sent", actor, "admin", uid, ctx->client_ip,
               "", 0, 0, 0);
  forgo_http_json(ctx, 200,
                  "{\"ok\":true,\"message\":\"verification email sent\"}");
}

static void handle_approve_user(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  const char *uid = forgo_http_param(ctx, "id");
  if (!uid)
    uid = "";
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_approve_user(&g_admin, uid, json, sizeof(json));
  if (s < 300)
    audit_notify("admin.user.approved", actor, "admin", uid, ctx->client_ip, "",
                 0, NOTIFY_STATS | NOTIFY_USERS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_list_user_sessions(ForgoHttpCtx *ctx) {
  const char *uid = forgo_http_param(ctx, "id");
  if (!uid)
    uid = "";
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s =
      forgo_auth_admin_list_user_sessions(&g_admin, uid, json, sizeof(json));
  forgo_http_json(ctx, s, json);
}

static void handle_delete_user_sessions(ForgoHttpCtx *ctx) {
  const char *uid = forgo_http_param(ctx, "id");
  if (!uid)
    uid = "";
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s =
      forgo_auth_admin_revoke_user_sessions(&g_admin, uid, json, sizeof(json));
  if (s < 300) {
    user_sse_kick(uid, "session_revoked");
    g_sse_gen_stats++;
    g_sse_session_overflow = 1; /* bulk revoke — force full reload */
    g_sse_gen_sessions++;
  }
  forgo_http_json(ctx, s, json);
}

static void handle_delete_user_session(ForgoHttpCtx *ctx) {
  const char *uid = forgo_http_param(ctx, "id");
  const char *sid = forgo_http_param(ctx, "sid");
  if (!uid)
    uid = "";
  if (!sid)
    sid = "";
  const ForgoAuthStoreUserSession *sess =
      g_store->ops->find_user_session(g_store, sid);
  if (!sess || strcmp(sess->user_id, uid) != 0) {
    forgo_http_json(ctx, 404, "{\"error\":\"session not found\"}");
    return;
  }
  if (g_store->ops->revoke_user_session(g_store, sid) != 0) {
    forgo_http_json(ctx, 500, "{\"error\":\"session not revoked\"}");
    return;
  }
  user_sse_kick_session(sid, "session_revoked");
  sse_buffer_session(sid, uid, 1);
  g_sse_gen_sessions++;
  forgo_http_json(ctx, 200, "{\"ok\":true}");
}

static void handle_list_user_roles(ForgoHttpCtx *ctx) {
  const char *uid = forgo_http_param(ctx, "id");
  if (!uid)
    uid = "";
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_list_user_roles(&g_admin, uid, json, sizeof(json));
  forgo_http_json(ctx, s, json);
}

static void handle_add_user_role(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  const char *uid = forgo_http_param(ctx, "id");
  if (!uid)
    uid = "";
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_add_user_role(&g_admin, uid, ctx->body, json,
                                         sizeof(json));
  if (s < 300) {
    char domain_id[128], role[128], detail[260];
    forgo_json_find_string(ctx->body, "domain_id", domain_id,
                           sizeof(domain_id));
    forgo_json_find_string(ctx->body, "role", role, sizeof(role));
    snprintf(detail, sizeof(detail), "%s in %s", role, domain_id);
    audit_notify("admin.user.role.added", actor, "admin", uid, ctx->client_ip,
                 detail, 0, NOTIFY_STATS, 0);
    user_sse_notify_authorization_change(uid);
  }
  forgo_http_json(ctx, s, json);
}

static void handle_remove_user_role(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  const char *uid = forgo_http_param(ctx, "id");
  char role[128] = "", domain_id[128] = "", detail[260];
  /* Query values are kept only until the next one is asked for */
  const char *value = forgo_http_param(ctx, "role");
  if (value)
    snprintf(role, sizeof(role), "%s", value);
  value = forgo_http_query(ctx, "domain_id");
  if (value)
    snprintf(domain_id, sizeof(domain_id), "%s", value);
  if (!uid)
    uid = "";
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_remove_user_role(
      &g_admin, uid, value ? domain_id : NULL, role, json, sizeof(json));
  if (s < 300) {
    snprintf(detail, sizeof(detail), "%s in %s", role, domain_id);
    audit_notify("admin.user.role.removed", actor, "admin", uid, ctx->client_ip,
                 detail, 0, NOTIFY_STATS, 0);
    user_sse_notify_authorization_change(uid);
  }
  forgo_http_json(ctx, s, json);
}

static void handle_disable_user(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  const char *uid = forgo_http_param(ctx, "id");
  if (!uid)
    uid = "";
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_update_user(&g_admin, uid, "{\"status\":2}", json,
                                       sizeof(json));
  if (s < 300) {
    user_sse_kick(uid, "disabled");
    audit_notify("admin.user.disabled", actor, "admin", uid, ctx->client_ip, "",
                 0, NOTIFY_STATS | NOTIFY_USERS, 0);
  }
  forgo_http_json(ctx, s, json);
}

static void handle_enable_user(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  const char *uid = forgo_http_param(ctx, "id");
  if (!uid)
    uid = "";
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_update_user(&g_admin, uid, "{\"status\":1}", json,
                                       sizeof(json));
  if (s < 300)
    audit_notify("admin.user.enabled", actor, "admin", uid, ctx->client_ip, "",
                 0, NOTIFY_STATS | NOTIFY_USERS, 0);
  forgo_http_json(ctx, s, json);
}

/* -- Domain handlers ------------------------------------------------------ */

static void handle_list_domains(ForgoHttpCtx *ctx) {
  ForgoAuthStoreListQuery lq = parse_list_query(ctx);
  size_t cap;
  char *json = list_json_alloc(lq.limit, sizeof(ForgoAuthStoreDomain), &cap);
  if (!json) {
    forgo_http_error(ctx, 500, "out of memory");
    return;
  }
  int s = forgo_auth_admin_list_domains(&g_admin, &lq, json, cap);
  forgo_http_json(ctx, s, json);
  free(json);
}

static void handle_create_domain(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s =
      forgo_auth_admin_create_domain(&g_admin, ctx->body, json, sizeof(json));
  if (s < 300)
    audit_notify("admin.domain.created", actor, "admin", "", ctx->client_ip, "",
                 0, NOTIFY_STATS | NOTIFY_APPS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_get_domain(ForgoHttpCtx *ctx) {
  const char *id = forgo_http_param(ctx, "id");
  size_t cap;
  char *json = list_json_alloc(4, sizeof(ForgoAuthStoreDomain), &cap);
  if (!json) {
    forgo_http_error(ctx, 500, "out of memory");
    return;
  }
  int s = forgo_auth_admin_get_domain(&g_admin, id ? id : "", json, cap);
  forgo_http_json(ctx, s, json);
  free(json);
}

static void handle_update_domain(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  const char *id = forgo_http_param(ctx, "id");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_update_domain(&g_admin, id ? id : "", ctx->body,
                                         json, sizeof(json));
  if (s < 300)
    audit_notify("admin.domain.updated", actor, "admin", id ? id : "",
                 ctx->client_ip, "", 0, NOTIFY_STATS | NOTIFY_APPS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_delete_domain(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  const char *id = forgo_http_param(ctx, "id");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_delete_domain(&g_admin, id ? id : "", json,
                                         sizeof(json));
  if (s < 300)
    audit_notify("admin.domain.deleted", actor, "admin", id ? id : "",
                 ctx->client_ip, "", 0, NOTIFY_STATS | NOTIFY_APPS, 0);
  forgo_http_json(ctx, s, json);
}

/* -- Invite handlers ------------------------------------------------------ */

static void handle_list_invites(ForgoHttpCtx *ctx) {
  ForgoAuthStoreListQuery lq = parse_list_query(ctx);
  size_t cap;
  char *json = list_json_alloc(lq.limit, sizeof(ForgoAuthStoreInvite), &cap);
  if (!json) {
    forgo_http_error(ctx, 500, "out of memory");
    return;
  }
  int s = forgo_auth_admin_list_invites(&g_admin, &lq, json, cap);
  forgo_http_json(ctx, s, json);
  free(json);
}

static void handle_create_invite(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s =
      forgo_auth_admin_create_invite(&g_admin, ctx->body, json, sizeof(json));
  if (s < 300)
    audit_notify("admin.invite.created", actor, "admin", "", ctx->client_ip, "",
                 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_delete_invite(ForgoHttpCtx *ctx) {
  const char *id = forgo_http_param(ctx, "id");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_delete_invite(&g_admin, id ? id : "", json,
                                         sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

/* -- Username governance handlers ----------------------------------------- */

static void handle_list_reserved_usernames(ForgoHttpCtx *ctx) {
  ForgoAuthStoreListQuery lq = parse_list_query(ctx);
  size_t cap;
  char *json =
      list_json_alloc(lq.limit, sizeof(ForgoAuthStoreReservedUsername), &cap);
  if (!json) {
    forgo_http_error(ctx, 500, "out of memory");
    return;
  }
  int s = forgo_auth_admin_list_reserved_usernames(&g_admin, &lq, json, cap);
  forgo_http_json(ctx, s, json);
  free(json);
}

static void handle_add_reserved_username(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_add_reserved_username(&g_admin, ctx->body, json,
                                                 sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_delete_reserved_username(ForgoHttpCtx *ctx) {
  const char *u = forgo_http_param(ctx, "u");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_remove_reserved_username(&g_admin, u ? u : "", json,
                                                    sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_list_blocked_usernames(ForgoHttpCtx *ctx) {
  ForgoAuthStoreListQuery lq = parse_list_query(ctx);
  size_t cap;
  char *json =
      list_json_alloc(lq.limit, sizeof(ForgoAuthStoreBlockedUsername), &cap);
  if (!json) {
    forgo_http_error(ctx, 500, "out of memory");
    return;
  }
  int s = forgo_auth_admin_list_blocked_usernames(&g_admin, &lq, json, cap);
  forgo_http_json(ctx, s, json);
  free(json);
}

static void handle_add_blocked_username(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_add_blocked_username(&g_admin, ctx->body, json,
                                                sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_delete_blocked_username(ForgoHttpCtx *ctx) {
  const char *u = forgo_http_param(ctx, "u");
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_remove_blocked_username(&g_admin, u ? u : "", json,
                                                   sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

/* -- Batch username handlers ----------------------------------------------- */

static void handle_batch_add_reserved(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_batch_add_reserved(&g_admin, ctx->body, json,
                                              sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_batch_delete_reserved(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_batch_remove_reserved(&g_admin, ctx->body, json,
                                                 sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_batch_add_blocked(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_batch_add_blocked(&g_admin, ctx->body, json,
                                             sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

static void handle_batch_delete_blocked(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_batch_remove_blocked(&g_admin, ctx->body, json,
                                                sizeof(json));
  if (s < 300)
    audit_notify(NULL, NULL, NULL, NULL, NULL, NULL, 0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

/* -- Session / log / meta handlers ---------------------------------------- */

static void handle_list_all_sessions(ForgoHttpCtx *ctx) {
  ForgoAuthStoreListQuery lq = parse_list_query(ctx);
  lq.method = forgo_http_query(ctx, "method");
  size_t cap;
  char *json =
      list_json_alloc(lq.limit, sizeof(ForgoAuthStoreUserSession), &cap);
  if (!json) {
    forgo_http_error(ctx, 500, "out of memory");
    return;
  }
  int s = forgo_auth_admin_list_all_sessions(&g_admin, &lq, json, cap);
  forgo_http_json(ctx, s, json);
  free(json);
}

static void handle_list_logs(ForgoHttpCtx *ctx) {
  ForgoAuthStoreListQuery lq = parse_list_query(ctx);
  const char *type_filter = forgo_http_query(ctx, "type");
  const char *since_str = forgo_http_query(ctx, "since");
  time_t since = since_str ? (time_t)atol(since_str) : 0;
  size_t cap;
  char *json =
      list_json_alloc(lq.limit, sizeof(ForgoAuthStoreAuditEvent), &cap);
  if (!json) {
    forgo_http_error(ctx, 500, "out of memory");
    return;
  }
  int s = forgo_auth_admin_list_logs_q(&g_admin, &lq, type_filter, since, json,
                                       cap);
  forgo_http_json(ctx, s, json);
  free(json);
}

static void handle_log_stats(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = forgo_auth_admin_log_stats(&g_admin, json, sizeof(json));
  forgo_http_json(ctx, s, json);
}

static void handle_admin_me(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  ForgoJsonWriter mew;
  forgo_json_writer_init(&mew, json, sizeof(json));
  forgo_json_write_obj_open(&mew);
  const char *uid = validate_user_session(ctx);
  if (uid) {
    const ForgoAuthStoreUser *u = g_store->ops->find_user(g_store, uid);
    forgo_json_write_kv_str(&mew, "user", u ? u->username : "");
  } else {
    forgo_json_write_kv_str(&mew, "user", "");
  }
  forgo_json_write_obj_close(&mew);
  forgo_http_json(ctx, 200, json);
}

static int reload_config(int grace, char *json, size_t cap);

static void handle_config_reload(ForgoHttpCtx *ctx) {
  const char *actor = (const char *)ctx->user_data;
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  int s = reload_config(1, json, sizeof(json));
  /* The supervisor tells the other workers */
  if (s == 200 && g_supervisor)
    kill(g_supervisor, SIGHUP);
  audit_notify("admin.config.reloaded", actor, "admin", "", ctx->client_ip, "",
               0, NOTIFY_STATS, 0);
  forgo_http_json(ctx, s, json);
}

/* ========================================================================= */
/*  Signing Keys                                                             */
/* ========================================================================= */

/* The key given with --key, if one was */
static ForgoAuthOAuthKey g_configured_key;
static int g_has_configured_key;
static ForgoAuthKeyringStamp g_keyring_stamp;
static time_t g_keyring_failed_at; /* when it last couldn't be read, or 0 */

/* Sign and verify with these from now on. */
static int use_keyring(const ForgoAuthKeyring *ring) {
  ForgoAuthOAuthKey keys[FORGO_AUTH_OAUTH_MAX_KEYS];
  int n = ring->n;
  memcpy(keys, ring->keys, sizeof(keys));
  /* A configured key that the keyring doesn't know may be another server's:
     what it signed is valid. A retired one isn't used. */
  if (g_has_configured_key && n < FORGO_AUTH_OAUTH_MAX_KEYS) {
    char kid[17], other[17];
    int known = 0;
    forgo_auth_oauth_key_id(&g_configured_key.key, kid);
    for (int i = 0; i < n; i++) {
      forgo_auth_oauth_key_id(&keys[i].key, other);
      known |= strcmp(kid, other) == 0;
    }
    if (!known && !forgo_auth_keyring_is_retired(ring, kid)) {
      keys[n] = g_configured_key;
      keys[n++].active = 0;
    }
  }
  int rc = forgo_auth_oauth_set_keys(g_srv, keys, n);
  forgo_crypto_wipe(keys, sizeof(keys));
  return rc;
}

/* At the start. The keyring says which keys there are and which one signs; the
   first server to use it puts its own key in. Returns 0 or -1. */
static int open_keyring(int given_key) {
  if (!g_config.keyring_path[0])
    return 0;
  ForgoAuthKeyring ring;
  int lock = forgo_auth_keyring_lock(g_config.keyring_path);
  if (lock < 0) {
    fprintf(stderr, "forgo: keyring: can't use %s: %s\n", g_config.keyring_path,
            strerror(errno));
    return -1;
  }
  g_keyring_stamp = forgo_auth_keyring_stamp(g_config.keyring_path);
  int rc = forgo_auth_keyring_read(g_config.keyring_path, &ring);
  if (rc == 0) {
    ring.n = forgo_auth_oauth_get_keys(g_srv, ring.keys);
    rc = forgo_auth_keyring_write(g_config.keyring_path, &ring) == 0 ? 1 : -1;
    g_keyring_stamp = forgo_auth_keyring_stamp(g_config.keyring_path);
  }
  forgo_auth_keyring_unlock(lock);
  if (rc < 0)
    return -1;

  if (given_key) {
    ForgoAuthOAuthKey keys[FORGO_AUTH_OAUTH_MAX_KEYS];
    char kid[17];
    forgo_auth_oauth_get_keys(g_srv, keys);
    g_configured_key = keys[0];
    g_has_configured_key = 1;
    forgo_crypto_wipe(keys, sizeof(keys));
    forgo_auth_oauth_key_id(&g_configured_key.key, kid);
    int signs = 0;
    for (int i = 0; i < ring.n; i++) {
      char other[17];
      forgo_auth_oauth_key_id(&ring.keys[i].key, other);
      signs |= ring.keys[i].active && strcmp(kid, other) == 0;
    }
    if (!signs)
      fprintf(stderr,
              "forgo: note: the configured key (%s) %s. The keyring says which "
              "key signs\n",
              kid,
              forgo_auth_keyring_is_retired(&ring, kid)
                  ? "is retired and not used"
                  : "doesn't sign");
  }
  rc = use_keyring(&ring);
  forgo_crypto_wipe(&ring, sizeof(ring));
  return rc;
}

/* Take over what another worker or server did to the keyring. */
static void refresh_keyring(void) {
  if (!g_config.keyring_path[0])
    return;
  ForgoAuthKeyringStamp now = forgo_auth_keyring_stamp(g_config.keyring_path);
  if (memcmp(&now, &g_keyring_stamp, sizeof(now)) == 0 ||
      (g_keyring_failed_at && g_keyring_failed_at == time(NULL)))
    return;
  ForgoAuthKeyring ring;
  /* If it can't be read, the keys until now stay in use, and it is tried again:
     one of them may have been retired */
  if (forgo_auth_keyring_read(g_config.keyring_path, &ring) == 1 &&
      use_keyring(&ring) == 0) {
    g_keyring_stamp = now;
    g_keyring_failed_at = 0;
  } else {
    g_keyring_failed_at = time(NULL);
  }
  forgo_crypto_wipe(&ring, sizeof(ring));
}

/* ========================================================================= */
/*  Key Management API Handlers                                              */
/* ========================================================================= */

#define NOTIFY_KEYS 0x10

/* Middleware: require Bearer token (not just session cookie) for key ops */
static void mw_require_bearer(ForgoHttpCtx *ctx, ForgoHttpHandler next) {
  char token[256];
  if (parse_bearer_token(ctx->auth_header ? ctx->auth_header : "", token,
                         sizeof(token)) != 0 ||
      verify_admin_bearer(token) != 0) {
    forgo_http_error(ctx, 401, "unauthorized");
    return;
  }
  const char *uid = validate_user_session(ctx);
  ctx->user_data = (void *)(uid ? uid : "admin");
  /* Half of a request isn't one that wants less */
  if (strncmp(ctx->path, "/api/", 5) == 0 && ctx->body && *ctx->body &&
      !forgo_json_is_object(ctx->body)) {
    forgo_http_error(ctx, 400, "the body isn't a JSON object");
    return;
  }
  next(ctx);
}

static void handle_list_keys(ForgoHttpCtx *ctx) {
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, sizeof(json));
  forgo_json_write_obj_open(&w);

  /* Signing keys */
  forgo_json_write_key(&w, "signing_keys");
  forgo_json_write_arr_open(&w);
  ForgoAuthOAuthKey keys[FORGO_AUTH_OAUTH_MAX_KEYS];
  int n = forgo_auth_oauth_get_keys(g_srv, keys);
  for (int i = 0; i < n; i++) {
    char kid[17];
    forgo_auth_oauth_key_id(&keys[i].key, kid);
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "kid", kid);
    forgo_json_write_kv_str(&w, "status",
                            keys[i].active ? "active" : "verify_only");
    forgo_json_write_kv_long(&w, "created_at", (long)keys[i].created_at);
    forgo_json_write_kv_bool(&w, "active", keys[i].active);
    forgo_json_write_obj_close(&w);
  }
  forgo_crypto_wipe(keys, sizeof(keys));
  forgo_json_write_arr_close(&w);

  /* Enough of it to compare servers */
  char enc_id[17];
  snprintf(enc_id, sizeof(enc_id), "%.16s", g_vault.id);
  forgo_json_write_kv_str(&w, "encryption_key_id", enc_id);

  /* Admin token status */
  forgo_json_write_kv_bool(&w, "admin_token_configured",
                           g_config.admin_token[0] != '\0');

  forgo_json_write_obj_close(&w);
  forgo_http_json(ctx, 200, json);
}

/* Rotate the signing key, or retire the one named, in the keyring that all
   workers and servers read. Returns NULL, or what is wrong. */
static int in_keyring(const ForgoAuthKeyring *ring, const char *kid) {
  char other[17];
  for (int i = 0; i < ring->n; i++) {
    forgo_auth_oauth_key_id(&ring->keys[i].key, other);
    if (strcmp(kid, other) == 0)
      return 1;
  }
  return 0;
}

static const char *change_keyring(const char *retire, char new_kid[17]) {
  if (!g_config.keyring_path[0])
    return "keyring_path must be set: keys that aren't saved are gone at the "
           "next start, and unknown to other workers";
  int lock = forgo_auth_keyring_lock(g_config.keyring_path);
  if (lock < 0)
    return "the keyring can't be locked";

  ForgoAuthKeyring ring;
  const char *wrong = NULL;
  if (forgo_auth_keyring_read(g_config.keyring_path, &ring) != 1 ||
      forgo_auth_oauth_set_keys(g_srv, ring.keys, ring.n) != 0) {
    wrong = "the keyring can't be read";
  } else if (retire) {
    /* The configured key may never have been in the keyring */
    char configured[17] = "";
    if (g_has_configured_key)
      forgo_auth_oauth_key_id(&g_configured_key.key, configured);
    if (forgo_auth_oauth_retire_signing_key(g_srv, retire) != 0 &&
        (strcmp(configured, retire) != 0 || in_keyring(&ring, retire) ||
         forgo_auth_keyring_is_retired(&ring, retire)))
      wrong = "no such key, or it is the one that signs";
    else
      forgo_auth_keyring_add_retired(&ring, retire);
  } else {
    const char *kid = forgo_auth_oauth_rotate_signing_key(g_srv);
    if (!kid)
      wrong = "there are 4 keys: retire one first";
    else
      snprintf(new_kid, 17, "%s", kid);
  }
  if (!wrong) {
    ring.n = forgo_auth_oauth_get_keys(g_srv, ring.keys);
    if (forgo_auth_keyring_write(g_config.keyring_path, &ring) != 0)
      wrong = "the keyring can't be written";
  }
  /* What is on disk now is what counts, whatever happened */
  g_keyring_stamp = (ForgoAuthKeyringStamp){0};
  g_keyring_failed_at = 0;
  refresh_keyring();
  forgo_crypto_wipe(&ring, sizeof(ring));
  forgo_auth_keyring_unlock(lock);
  return wrong;
}

static void key_changed(ForgoHttpCtx *ctx, const char *event, const char *kid,
                        const char *message) {
  audit_notify(event, (const char *)ctx->user_data, "admin", kid,
               ctx->client_ip, "", 2, NOTIFY_STATS, 0);
  char json[256];
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, sizeof(json));
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_bool(&w, "ok", 1);
  forgo_json_write_kv_str(&w, "kid", kid);
  forgo_json_write_kv_str(&w, "message", message);
  forgo_json_write_obj_close(&w);
  forgo_http_json(ctx, 200, json);
}

static void handle_rotate_signing_key(ForgoHttpCtx *ctx) {
  char kid[17];
  const char *wrong = change_keyring(NULL, kid);
  if (wrong)
    forgo_http_error(ctx, 409, wrong);
  else
    key_changed(ctx, "key.signing.rotated", kid, "signing key rotated");
}

static void handle_retire_signing_key(ForgoHttpCtx *ctx) {
  const char *kid = forgo_http_param(ctx, "kid");
  const char *wrong = change_keyring(kid ? kid : "", NULL);
  if (wrong)
    forgo_http_error(ctx, 400, wrong);
  else
    key_changed(ctx, "key.signing.retired", kid, "key retired");
}

/* ========================================================================= */
/*  Signal Handlers                                                          */
/* ========================================================================= */

static void sighandler(int sig) {
  (void)sig;
  running = 0;
}


static ForgoAuthOAuthConfig oauth_config(void) {
  return (ForgoAuthOAuthConfig){
      .issuer = g_config.issuer,
      .privkey_pem_path =
          g_config.privkey_path[0] ? g_config.privkey_path : NULL,
      .signing_alg = g_config.signing_alg,
      .access_token_ttl = g_config.access_token_ttl,
      .auth_code_ttl = g_config.auth_code_ttl,
      .device_code_ttl = g_config.device_code_ttl,
      .device_poll_interval = g_config.device_poll_interval,
      .refresh_token_ttl = g_config.refresh_token_ttl,
      .store = g_store,
  };
}

/* Take over a changed config file. With grace, a replaced admin token is good
   for another minute: requests that have it are on their way. */
static int reload_config(int grace, char *json, size_t cap) {
  char before[FORGO_AUTH_CONFIG_MAX_STR];
  memcpy(before, g_config.admin_token, sizeof(before));
  int rc = forgo_auth_admin_reload_config(&g_admin, json, cap);
  if (rc == 200) {
    ForgoAuthOAuthConfig oauth = oauth_config();
    forgo_auth_oauth_set_lifetimes(g_srv, &oauth);
  }
  if (grace && before[0] && strcmp(before, g_config.admin_token) != 0) {
    memcpy(g_old_admin_token, before, sizeof(before));
    g_old_admin_token_expires = time(NULL) + 60;
  }
  forgo_crypto_wipe(before, sizeof(before));
  return rc;
}

/* How often each worker deletes what has expired */
#define PURGE_SEC 600

/* First thing in a forked worker. One that can't reach the store is started
   again by the supervisor, after a moment. If the configuration has been
   reloaded since the start, the supervisor's copy is the old one. */
static void worker_started(int reloaded) {
  if (g_store->ops->connect(g_store) != 0) {
    fprintf(stderr, "forgo-auth-server: worker can't open the store\n");
    sleep(1);
    _exit(1);
  }
  char json[FORGO_AUTH_ADMIN_MAX_JSON];
  if (reloaded && reload_config(0, json, sizeof(json)) != 200) {
    /* With the old configuration an old admin token would be valid */
    fprintf(stderr, "forgo-auth-server: worker can't read the configuration\n");
    sleep(1);
    _exit(1);
  }
}

static void sighup_handler(int sig) {
  (void)sig;
  reload_requested = 1;
}

/* ========================================================================= */
/*  Requests                                                                 */
/* ========================================================================= */

/* The path as it is logged: without what is as good as a password. Queries
   aren't logged at all, as many have such things. */
static void log_request(const char *method, const char *path, int has_query) {
  static const char *const secret_after[] = {"/invite/", "/invites/",
                                             "/sessions/"};
  int len = (int)strlen(path);
  const char *hidden = "";
  for (size_t i = 0; i < sizeof(secret_after) / sizeof(secret_after[0]); i++) {
    const char *p = strstr(path, secret_after[i]);
    if (p) {
      len = (int)(p - path) + (int)strlen(secret_after[i]);
      hidden = "[redacted]";
    }
  }
  /* The client's text: nothing that would act on a terminal */
  char safe[256];
  int n = 0;
  for (; n < len && n < (int)sizeof(safe) - 1; n++)
    safe[n] = path[n] > 0x20 && path[n] < 0x7f ? path[n] : '?';
  safe[n] = '\0';
  fprintf(stderr, "  %.8s %s%s%s\n", method, safe, hidden,
          has_query ? "?[redacted]" : "");
}

/* Whether two URLs are of one site: scheme, host and port. b may go on. */
static int same_origin(const char *origin, const char *b) {
  size_t n = strlen(origin);
  return n > 0 && strncasecmp(origin, b, n) == 0 &&
         (b[n] == '\0' || b[n] == '/');
}

/* Whether another site made the browser send a request that changes something,
   with the user's cookies. SameSite cookies don't stop a sibling subdomain. */
static int is_cross_site(const ForgoHttpRequest *req) {
  /* These take no cookies, and other sites' pages may use them */
  static const char *const OPEN[] = {"/oauth/token", "/oauth/device/code",
                                     "/oauth/revoke", "/oauth/introspect"};
  if (strcmp(req->method, "GET") == 0 || strcmp(req->method, "HEAD") == 0 ||
      strcmp(req->method, "OPTIONS") == 0 || req->authorization)
    return 0;
  for (size_t i = 0; i < sizeof(OPEN) / sizeof(OPEN[0]); i++)
    if (strcmp(req->path, OPEN[i]) == 0)
      return 0;

  /* The browser's own word, and that of older ones. Programs say neither. */
  const char *site = req->fetch_site, *origin = req->origin;
  if (site && (strcmp(site, "same-origin") == 0 || strcmp(site, "none") == 0))
    return 0;
  if (!origin)
    return site != NULL;
  const char *host = strstr(origin, "://");
  return !(host && req->host && strcasecmp(host + 3, req->host) == 0) &&
         !same_origin(origin, g_config.issuer) &&
         !same_origin(origin, g_config.cors_admin_origin);
}

static void handle_request(ForgoHttpCtx *ctx, const ForgoHttpRequest *req) {
  /* Whose request it is, if a proxy passed it on */
  char ip[FORGO_AUTH_STORE_MAX_IP];
  const char *peer = ctx->client_ip;
  forgo_auth_util_client_ip(peer, req->forwarded_for, g_config.trusted_proxies,
                            ip, sizeof(ip));
  /* The server doesn't use it after this function */
  /* cppcheck-suppress autoVariables */
  ctx->client_ip = ip;
  static int proxy_warned;
  if (req->forwarded_for && !proxy_warned &&
      forgo_auth_util_ip_in(peer, g_config.trusted_proxies) != 1) {
    proxy_warned = 1;
    fprintf(stderr,
            "forgo-auth-server: warning: %s sends X-Forwarded-For, and isn't "
            "in trusted_proxies. If it is your proxy, add it: until then all "
            "of its clients share one rate limit\n",
            peer);
  }

  /* Tools on this machine aren't limited, but a proxy's clients are */
  int local = !req->forwarded_for &&
              forgo_auth_util_ip_in(peer, "127.0.0.0/8, ::1") == 1;
  int is_static = strncmp(req->path, "/static/", 8) == 0;
  if (!local && !is_static && rate_limit_check(ip) != 0) {
    forgo_http_respond_extra(ctx, 429, "application/json",
                             "Retry-After: 60\r\n",
                             "{\"error\":\"too_many_requests\"}");
    return;
  }
  log_request(req->method, req->path, req->query[0] != 0);
  if (is_cross_site(req)) {
    forgo_http_respond(ctx, 403, "text/plain",
                       "This request came from another site.");
    return;
  }
  refresh_keyring();

  /* Admin-scoped API rewrite */
  if (strncmp(req->path, "/admin/api/v1", 13) == 0 &&
      (req->path[13] == '/' || req->path[13] == '\0'))
    ctx->path = req->path + 6;

  g_store->failed = 0;
  if (strcmp(req->method, "OPTIONS") == 0)
    handle_options(ctx); /* whatever the path */
  else
    forgo_http_dispatch(&g_router, ctx);
  /* What was answered may not be so: that a session or token isn't valid, or
     that something was saved */
  if (g_store->failed && !ctx->keep_open) {
    int page = strncmp(ctx->path, "/api/", 5) != 0 &&
               strncmp(ctx->path, "/oauth/", 7) != 0;
    forgo_http_server_unanswer(ctx);
    forgo_http_respond_extra(
        ctx, 503, page ? "text/plain" : "application/json",
        "Retry-After: 5\r\n",
        page ? "The server can't do this at the moment. Please try again."
             : "{\"error\":\"temporarily_unavailable\"}");
  }

  /* Broadcast new audit events and stats to SSE clients */
  sse_broadcast_events();
  if (g_sse_gen_stats > 0) {
    sse_broadcast_stats();
    g_sse_gen_stats = 0;
  }
  if (g_sse_gen_users > 0) {
    sse_broadcast_users();
    g_sse_gen_users = 0;
  }
  if (g_sse_gen_sessions > 0) {
    sse_broadcast_sessions();
    g_sse_gen_sessions = 0;
  }
  if (g_sse_gen_domains > 0) {
    user_sse_broadcast_domains();
    g_sse_gen_domains = 0;
  }
}

#define MAX_CONNECTIONS 1024 /* for each worker */

/* How many connections this process can have, after asking for enough. */
static int connection_limit(void) {
  struct rlimit l;
  const rlim_t spare = 64; /* for the store, keys and assets */
  if (getrlimit(RLIMIT_NOFILE, &l) != 0)
    return 128;
  if (l.rlim_cur < MAX_CONNECTIONS + spare) {
    rlim_t want = MAX_CONNECTIONS + spare;
    if (l.rlim_max != RLIM_INFINITY && want > l.rlim_max)
      want = l.rlim_max;
    struct rlimit more = {.rlim_cur = want, .rlim_max = l.rlim_max};
    if (setrlimit(RLIMIT_NOFILE, &more) == 0)
      l = more;
  }
  if (l.rlim_cur >= MAX_CONNECTIONS + spare)
    return MAX_CONNECTIONS;
  return l.rlim_cur > 2 * spare ? (int)(l.rlim_cur - spare) : (int)spare;
}

/* ========================================================================= */
/*  Checks at the start                                                      */
/* ========================================================================= */

static int store_is_memory(void) {
  return !g_config.store_uri[0] || strcmp(g_config.store_uri, "memory") == 0;
}

/* There must be an encryption key, unless nothing outlives the server. */
/* --backup: a copy that is whole, though the server may be running. The files
   of the database copied one after the other may not be. */
static int backup(const char *to) {
  char why[256] =
      "only a SQLite store is copied this way. For PostgreSQL there "
      "is pg_dump";
  int rc = -1;
  umask(0077);
#ifdef FORGO_SQLITE
  if (strncmp(g_config.store_uri, "sqlite:", 7) == 0)
    rc = forgo_auth_store_sqlite_backup(g_config.store_uri + 7, to, why,
                                        sizeof(why));
#endif
  if (rc != 0)
    fprintf(stderr, "forgo: ERROR: no backup: %s\n", why);
  else
    fprintf(stderr, "forgo: %s is a copy of the database\n", to);
  return rc != 0;
}

static int check_encryption_key(void) {
  uint8_t dev_key[32];
  forgo_crypto_key_from_base64(FORGO_AUTH_DEV_ENCRYPTION_KEY, dev_key);
  const char *wrong = NULL;
  if (g_config.bad_encryption_key) {
    wrong = "FORGO_AUTH_ENCRYPTION_KEY (or _OLD) isn't 32 bytes in base64";
  } else if (!g_config.has_encryption_key) {
    if (store_is_memory())
      forgo_crypto_random_bytes(g_config.encryption_key, 32);
    else
      wrong = "FORGO_AUTH_ENCRYPTION_KEY isn't set: users' email addresses and "
              "authenticator secrets are encrypted with it";
  } else if (memcmp(g_config.encryption_key, dev_key, 32) == 0 &&
             !forgo_auth_config_issuer_is_loopback(g_config.issuer)) {
    wrong = "FORGO_AUTH_ENCRYPTION_KEY is the one for development, which "
            "anyone can know";
  }
  if (!wrong)
    return 0;
  fprintf(stderr,
          "forgo: ERROR: %s.\n"
          "forgo: Make one, and keep it: without it the data can't be read.\n"
          "forgo:   head -c 32 /dev/urandom | base64\n",
          wrong);
  return -1;
}

/* ========================================================================= */
/*  Main                                                                     */
/* ========================================================================= */

int main(int argc, char **argv) {
  CliArgs args = parse_args(argc, argv);

  /* Initialize config with defaults */
  forgo_auth_config_defaults(&g_config);

  /* Load config file if specified */
  if (args.config_path) {
    if (forgo_auth_config_load_file(&g_config, args.config_path) != 0) {
      fprintf(stderr, "Failed to load config file.\n");
      return 1;
    }
  }

  /* Apply environment variable overrides */
  if (forgo_auth_config_apply_env(&g_config) != 0)
    return 1;
  g_config.dev = args.dev;

  /* --dev fills in any fields still unset by config + env. CLI args below
     still override these. NOT FOR PRODUCTION — guarded by a startup banner. */
  if (args.dev) {
    if (!g_config.admin_token[0])
      snprintf(g_config.admin_token, sizeof(g_config.admin_token), "%s",
               FORGO_AUTH_DEV_ADMIN_TOKEN);
    if (!g_config.store_uri[0])
      snprintf(g_config.store_uri, sizeof(g_config.store_uri), "%s", "memory");
    /* secure_cookies must be off so the admin cookie works on http://localhost.
       Anyone running --dev with a TLS-terminating proxy is contradicting the
       flag's intent. */
    g_config.secure_cookies = 0;
  }

  /* Apply CLI argument overrides (highest priority) */
  if (args.port >= 0)
    g_config.port = args.port;
  if (args.bind)
    snprintf(g_config.bind, sizeof(g_config.bind), "%s", args.bind);
  else if (args.dev && !g_config.bind[0])
    snprintf(g_config.bind, sizeof(g_config.bind), "127.0.0.1");
  if (args.issuer)
    snprintf(g_config.issuer, sizeof(g_config.issuer), "%s", args.issuer);
  if (args.key_path)
    snprintf(g_config.privkey_path, sizeof(g_config.privkey_path), "%s",
             args.key_path);
  if (args.alg >= 0)
    g_config.signing_alg = args.alg;

  /* Dev assets path */
  if (args.dev_assets)
    g_dev_assets_path = args.dev_assets;

  /* Store URI override (CLI > env > config > default) */
  if (args.store_uri)
    snprintf(g_config.store_uri, sizeof(g_config.store_uri), "%s",
             args.store_uri);

  if (strcmp(g_config.store_uri, "memory://") == 0)
    snprintf(g_config.store_uri, sizeof(g_config.store_uri), "memory");

  if (args.backup)
    return backup(args.backup);

  /* Build issuer URL if not specified */
  if (!g_config.issuer[0]) {
    snprintf(g_config.issuer, sizeof(g_config.issuer), "http://localhost:%d",
             g_config.port);
  }

  /* Users come by https: their cookies go no other way */
  if (strncmp(g_config.issuer, "https://", 8) == 0)
    g_config.secure_cookies = 1;

  if (check_encryption_key() != 0 || forgo_auth_config_validate(&g_config) != 0)
    return 1;
  if (strncmp(g_config.issuer, "https://", 8) == 0 && store_is_memory())
    fprintf(stderr,
            "forgo: warning: the store is in memory: users, clients and logins "
            "are gone when the server stops. Set FORGO_AUTH_STORE\n");

  /* What it writes, such as a database, is for its owner only */
  umask(0077);

  /* Create storage backend */
  {
    const char *uri = g_config.store_uri;
    if (!uri[0] || strcmp(uri, "memory") == 0) {
      g_store = forgo_auth_store_memory_create();
    }
#ifdef FORGO_SQLITE
    else if (strncmp(uri, "sqlite:", 7) == 0) {
      g_store = forgo_auth_store_sqlite_create(uri + 7);
    }
#endif
#ifdef FORGO_POSTGRES
    else if (strncmp(uri, "postgres://", 11) == 0 ||
             strncmp(uri, "postgresql://", 13) == 0) {
      g_store = forgo_auth_store_postgres_create(uri);
    }
#endif
    else {
      /* Without what follows the scheme: it may be a password */
      fprintf(stderr, "Unknown store: %.*s...\n", (int)strcspn(uri, ":/"), uri);
      fprintf(stderr, "Supported: memory, sqlite:<path>"
#ifdef FORGO_POSTGRES
                      ", postgres://..."
#endif
                      "\n");
      return 1;
    }
  }
  if (!g_store) {
    fprintf(stderr, "Failed to create storage backend.\n");
    return 1;
  }

  char why[768];
  const char *accept = getenv("FORGO_AUTH_ACCEPT_LOST_RECORDS");
  int opened = forgo_auth_vault_open_store(
      &g_vault, g_store, g_config.encryption_key,
      g_config.has_old_encryption_key ? g_config.old_encryption_key : NULL,
      accept && strcmp(accept, "yes") == 0, why, sizeof(why));
  forgo_crypto_wipe(g_config.encryption_key, sizeof(g_config.encryption_key));
  forgo_crypto_wipe(g_config.old_encryption_key,
                    sizeof(g_config.old_encryption_key));
  if (opened != 0) {
    fprintf(stderr, "forgo: ERROR: %s.\n", why);
    /* It was checked above, and no call since has changed it */
    /* NOLINTNEXTLINE(clang-analyzer-core.NullDereference) */
    g_store->ops->destroy(g_store);
    return 1;
  }

  /* Initialize OAuth library */
  ForgoAuthOAuthConfig oauth_cfg = oauth_config();
  g_srv = forgo_auth_oauth_create(&oauth_cfg);
  if (!g_srv) {
    fprintf(stderr, "Failed to initialize OAuth server.\n");
    /* NOLINTNEXTLINE(clang-analyzer-core.NullDereference) */
    g_store->ops->destroy(g_store);
    return 1;
  }

  /* The signing key itself, where there are no files */
  const char *pem = getenv("FORGO_AUTH_KEY_PEM");
  if (pem && *pem) {
    ForgoAuthOAuthKey key = {.active = 1, .created_at = time(NULL)};
    if (forgo_crypto_ed25519_from_pem(&key.key, pem) != 0) {
      fprintf(stderr, "forgo: ERROR: FORGO_AUTH_KEY_PEM isn't an Ed25519 "
                      "private key in PEM (PKCS#8)\n");
      return 1;
    }
    forgo_auth_oauth_set_keys(g_srv, &key, 1);
    forgo_crypto_wipe(&key, sizeof(key));
  }
  int given_key = (pem && *pem) || g_config.privkey_path[0];
  if (!given_key && !g_config.keyring_path[0] && !store_is_memory())
    fprintf(stderr,
            "forgo: warning: the signing key is made up at each start. Tokens "
            "end with it, and other servers don't accept them. Set "
            "FORGO_AUTH_KEYRING_PATH, FORGO_AUTH_KEY or FORGO_AUTH_KEY_PEM\n");
  if (open_keyring(given_key) != 0) {
    fprintf(stderr, "forgo: ERROR: no signing keys. Not started.\n");
    return 1;
  }

  /* The store has the clients and domains: the file says which to set up */
  if (g_config.file) {
    ForgoAuthRecordsImport done;
    char reason[400];
    if (forgo_auth_records_import(
            g_store, g_config.file,
            !forgo_auth_config_issuer_is_loopback(g_config.issuer), &done,
            reason, sizeof(reason)) != 0) {
      fprintf(stderr, "forgo: ERROR: config file: %s\n", reason);
      return 1;
    }
    forgo_auth_config_drop_file(&g_config);
    fprintf(stderr,
            "forgo-auth-server: config file: %d domain(s), %d client(s): %d "
            "new or changed, %d removed\n",
            done.domains, done.clients, done.saved, done.removed);
  }
  if (forgo_auth_records_assign_old_roles(g_store) != 0 ||
      forgo_auth_records_warn(g_store) != 0) {
    fprintf(stderr, "forgo: ERROR: the store can't be read\n");
    return 1;
  }

  /* Set up admin context */
  g_admin.config = &g_config;
  g_admin.store = g_store;
  g_admin.vault = &g_vault;

  /* Initialize HTTP router */
  forgo_http_router_init(&g_router);

  /* Build security headers at startup (CSP, HSTS conditional on config) */
  {
    const char *hsts = g_config.secure_cookies
                           ? "Strict-Transport-Security: max-age=31536000; "
                             "includeSubDomains\r\n"
                           : "";

    /* Admin routes: restricted CORS (same-origin only, or configured origin) */
    const char *admin_cors = "";
    char admin_cors_buf[512] = "";
    if (g_config.cors_admin_origin[0]) {
      snprintf(admin_cors_buf, sizeof(admin_cors_buf),
               "Access-Control-Allow-Origin: %s\r\n"
               "Access-Control-Allow-Methods: GET, POST, DELETE, PUT, "
               "OPTIONS\r\n"
               "Access-Control-Allow-Headers: Authorization, Content-Type\r\n"
               "Access-Control-Max-Age: 86400\r\n"
               "Vary: Origin\r\n",
               g_config.cors_admin_origin);
      admin_cors = admin_cors_buf;
    }

    /* CSP policy notes:
     *   script-src 'self'  — No inline scripts, no eval. All JS via external
     *                        modules. This is the critical XSS defense.
     *   style-src 'self' 'unsafe-inline' — External stylesheets + inline style
     *                        attributes (style="..."). Inline style attributes
     *                        are NOT an XSS vector (they cannot execute code).
     *                        The CSP spec (W3C Level 3, §8.3) distinguishes
     *                        style injection from script injection for this
     *                        reason. Needed because HTML templates use inline
     *                        styles for layout (flex, width, margin-top, etc.).
     *   img-src data: https: — Icons in stylesheets, and those of domains.
     *   No form-action: browsers apply it to the redirect after a consent.
     *   See: https://www.w3.org/TR/CSP3/#directive-style-src */
    snprintf(g_admin_headers, sizeof(g_admin_headers),
             "Cache-Control: no-store\r\n"
             "X-Content-Type-Options: nosniff\r\n"
             "X-Frame-Options: DENY\r\n"
             "Content-Security-Policy: default-src 'self'; script-src 'self'; "
             "style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; "
             "base-uri 'none'; frame-ancestors 'none'\r\n"
             "%s%s",
             hsts, admin_cors);

    snprintf(g_static_headers, sizeof(g_static_headers),
             "Cache-Control: no-cache\r\n"
             "X-Content-Type-Options: nosniff\r\n%s",
             hsts);

    snprintf(g_public_headers, sizeof(g_public_headers),
             "Cache-Control: no-store\r\n"
             "X-Content-Type-Options: nosniff\r\n"
             "X-Frame-Options: DENY\r\n"
             "Content-Security-Policy: default-src 'self'; script-src 'self'; "
             "style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; "
             "base-uri 'none'; frame-ancestors 'none'\r\n"
             "%s"
             "Access-Control-Allow-Origin: *\r\n"
             "Access-Control-Allow-Methods: GET, POST, DELETE, PUT, "
             "OPTIONS\r\n"
             "Access-Control-Allow-Headers: Authorization, Content-Type\r\n"
             "Access-Control-Max-Age: 86400\r\n",
             hsts);

    if (g_config.secure_cookies)
      fprintf(stderr, "forgo-auth-server: secure cookies and HSTS enabled\n");
  }

  forgo_http_router_set_headers(&g_router, g_public_headers);
  forgo_http_router_not_found(&g_router, handle_not_found);

  /* Admin auth middleware (shared by API routes and introspection) */
  ForgoHttpMiddleware admin_mw[] = {mw_require_admin};

  /* Well-known endpoints */
  forgo_http_route(&g_router, FORGO_HTTP_GET,
                   "/.well-known/oauth-authorization-server", handle_discovery);
  forgo_http_route(&g_router, FORGO_HTTP_GET,
                   "/.well-known/openid-configuration", handle_discovery);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/.well-known/jwks.json",
                   handle_jwks);

  /* OAuth endpoints */
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/oauth/authorize",
                   handle_authorize_get);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/oauth/authorize",
                   handle_authorize_post);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/oauth/token", handle_token);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/oauth/revoke", handle_revoke);
  forgo_http_route_mw(&g_router, FORGO_HTTP_POST, "/oauth/introspect", admin_mw,
                      1, handle_introspect);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/oauth/device/code",
                   handle_device_authorize);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/oauth/device",
                   handle_device_page);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/oauth/device",
                   handle_device_approve);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/oauth/userinfo",
                   handle_userinfo);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/oauth/userinfo",
                   handle_userinfo);

  /* Per-client discovery */
  forgo_http_route(&g_router, FORGO_HTTP_GET,
                   "/oauth/:client_id/.well-known/openid-configuration",
                   handle_client_discovery);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/oauth/:client_id/jwks.json",
                   handle_client_jwks);

  /* User identity routes */
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/login", handle_login_get);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/login", handle_login_post);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/logout", handle_logout_post);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/login/email-code",
                   handle_email_code_get);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/login/email-code",
                   handle_login_post);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/register", handle_register_get);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/register",
                   handle_register_post);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/recover", handle_recover_get);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/recover", handle_recover_post);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/kicked", handle_kicked);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/disabled", handle_disabled_get);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/disabled",
                   handle_disabled_post);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/username/check",
                   handle_username_check);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/me", handle_me);
  /* The same, where browsers send the cookie of an admin too */
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/admin/me", handle_me);

  /* Account routes (specific paths before catch-all) */
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/account/totp/setup",
                   handle_totp_setup_get);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/account/totp/setup",
                   handle_totp_setup_post);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/account/email/verify",
                   handle_account_email_verify);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/account/email/resend",
                   handle_account_email_resend);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/account/display-name",
                   handle_account_display_name_post);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/account/username",
                   handle_account_username_post);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/account/email/change",
                   handle_account_email_change_post);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/account/email/confirm",
                   handle_account_email_confirm_post);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/account/delete",
                   handle_account_delete);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/account/domains/:id/join",
                   handle_account_domain_join);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/account/domains.json",
                   handle_account_domains);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/account/events",
                   handle_account_sse);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/account", handle_account_get);

  /* Invite routes */
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/invite/:code/status",
                   handle_invite_status);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/invite/:code",
                   handle_invite_get);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/invite/:code",
                   handle_invite_post);

  /* Component showcase (public, dev tool) */
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/components",
                   handle_components_showcase);

  /* Static assets */
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/static/:file", handle_static);

  /* Dev hot reload endpoint — only active with --dev-assets */
  if (g_dev_assets_path) {
    forgo_http_route(&g_router, FORGO_HTTP_GET, "/dev/change",
                     handle_dev_change);
  }

  /* Admin HTML routes */
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/admin/login",
                   handle_admin_login_post);
  forgo_http_route(&g_router, FORGO_HTTP_POST, "/admin/logout",
                   handle_admin_logout_post);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/admin/login",
                   handle_admin_login_get);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/admin/events",
                   handle_admin_events);

  /* Root redirect */
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/", handle_root);

  /* CORS preflight */

  /* Unauthenticated API routes */
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/api/v1/health",
                   handle_api_health);
  forgo_http_route(&g_router, FORGO_HTTP_GET, "/api/v1/ready",
                   handle_api_ready);

  /* Admin CRUD routes (all require admin auth middleware) */
#define ADMIN(m, p, h)                                                         \
  forgo_http_group_route(&g_router, "/api/v1", admin_mw, 1, m, p, h)

  /* Clients */
  ADMIN(FORGO_HTTP_GET, "/clients", handle_list_clients);
  ADMIN(FORGO_HTTP_POST, "/clients", handle_create_client);
  ADMIN(FORGO_HTTP_GET, "/clients/:id", handle_get_client);
  ADMIN(FORGO_HTTP_PUT | FORGO_HTTP_PATCH, "/clients/:id",
        handle_update_client);
  ADMIN(FORGO_HTTP_DELETE, "/clients/:id", handle_delete_client);

  /* Scopes */
  ADMIN(FORGO_HTTP_GET, "/scopes", handle_list_scopes);
  ADMIN(FORGO_HTTP_POST, "/scopes", handle_create_scope);
  ADMIN(FORGO_HTTP_DELETE, "/scopes/:name", handle_delete_scope);

  /* Roles */
  ADMIN(FORGO_HTTP_GET, "/roles", handle_list_roles);
  ADMIN(FORGO_HTTP_POST, "/roles", handle_create_role);
  ADMIN(FORGO_HTTP_PUT | FORGO_HTTP_PATCH, "/roles/:name", handle_update_role);
  ADMIN(FORGO_HTTP_DELETE, "/roles/:name", handle_delete_role);

  /* Users (static paths before parameterized) */
  ADMIN(FORGO_HTTP_GET, "/users/resolve", handle_resolve_users);
  ADMIN(FORGO_HTTP_GET, "/users", handle_list_users);
  ADMIN(FORGO_HTTP_POST, "/users", handle_create_user);
  ADMIN(FORGO_HTTP_GET, "/users/:id", handle_get_user);
  ADMIN(FORGO_HTTP_PUT | FORGO_HTTP_PATCH, "/users/:id", handle_update_user);
  ADMIN(FORGO_HTTP_DELETE, "/users/:id", handle_delete_user);

  /* User sub-resources */
  ADMIN(FORGO_HTTP_POST, "/users/:id/send-verification",
        handle_send_verification);
  ADMIN(FORGO_HTTP_POST, "/users/:id/approve", handle_approve_user);
  ADMIN(FORGO_HTTP_POST, "/users/:id/disable", handle_disable_user);
  ADMIN(FORGO_HTTP_POST, "/users/:id/enable", handle_enable_user);
  ADMIN(FORGO_HTTP_GET, "/users/:id/sessions", handle_list_user_sessions);
  ADMIN(FORGO_HTTP_DELETE, "/users/:id/sessions", handle_delete_user_sessions);
  ADMIN(FORGO_HTTP_DELETE, "/users/:id/sessions/:sid",
        handle_delete_user_session);
  ADMIN(FORGO_HTTP_GET, "/users/:id/roles", handle_list_user_roles);
  ADMIN(FORGO_HTTP_POST, "/users/:id/roles", handle_add_user_role);
  ADMIN(FORGO_HTTP_DELETE, "/users/:id/roles/:role", handle_remove_user_role);

  /* Domains */
  ADMIN(FORGO_HTTP_GET, "/domains", handle_list_domains);
  ADMIN(FORGO_HTTP_POST, "/domains", handle_create_domain);
  ADMIN(FORGO_HTTP_GET, "/domains/:id", handle_get_domain);
  ADMIN(FORGO_HTTP_PUT | FORGO_HTTP_PATCH, "/domains/:id",
        handle_update_domain);
  ADMIN(FORGO_HTTP_DELETE, "/domains/:id", handle_delete_domain);

  /* Invites */
  ADMIN(FORGO_HTTP_GET, "/invites", handle_list_invites);
  ADMIN(FORGO_HTTP_POST, "/invites", handle_create_invite);
  ADMIN(FORGO_HTTP_DELETE, "/invites/:id", handle_delete_invite);

  /* Username governance */
  ADMIN(FORGO_HTTP_GET, "/usernames/reserved", handle_list_reserved_usernames);
  ADMIN(FORGO_HTTP_POST, "/usernames/reserved", handle_add_reserved_username);
  ADMIN(FORGO_HTTP_DELETE, "/usernames/reserved/:u",
        handle_delete_reserved_username);
  ADMIN(FORGO_HTTP_GET, "/usernames/blocked", handle_list_blocked_usernames);
  ADMIN(FORGO_HTTP_POST, "/usernames/blocked", handle_add_blocked_username);
  ADMIN(FORGO_HTTP_DELETE, "/usernames/blocked/:u",
        handle_delete_blocked_username);
  ADMIN(FORGO_HTTP_POST, "/usernames/reserved/batch",
        handle_batch_add_reserved);
  ADMIN(FORGO_HTTP_POST, "/usernames/reserved/batch-delete",
        handle_batch_delete_reserved);
  ADMIN(FORGO_HTTP_POST, "/usernames/blocked/batch", handle_batch_add_blocked);
  ADMIN(FORGO_HTTP_POST, "/usernames/blocked/batch-delete",
        handle_batch_delete_blocked);

  /* Sessions, logs, meta */
  ADMIN(FORGO_HTTP_GET, "/sessions", handle_list_all_sessions);
  ADMIN(FORGO_HTTP_GET, "/logs", handle_list_logs);
  ADMIN(FORGO_HTTP_GET, "/logs/stats", handle_log_stats);
  ADMIN(FORGO_HTTP_GET, "/me", handle_admin_me);
  ADMIN(FORGO_HTTP_POST, "/config/reload", handle_config_reload);

  /* Key management (require Bearer token, not just session cookie) */
  ADMIN(FORGO_HTTP_GET, "/keys", handle_list_keys);

  /* Key rotation uses stricter Bearer-only middleware */
  ForgoHttpMiddleware key_mw[] = {mw_require_bearer};
  forgo_http_group_route(&g_router, "/api/v1", key_mw, 1, FORGO_HTTP_POST,
                         "/keys/signing/rotate", handle_rotate_signing_key);
  forgo_http_group_route(&g_router, "/api/v1", key_mw, 1, FORGO_HTTP_POST,
                         "/keys/signing/:kid/retire",
                         handle_retire_signing_key);

#undef ADMIN

  /* Initialize SSE pools */
  g_sse_pool_admin =
      (SsePool){g_sse_admin, &g_sse_count_admin, SSE_MAX_CONNS_ADMIN};
  g_sse_pool_user =
      (SsePool){g_sse_user, &g_sse_count_user, SSE_MAX_CONNS_USER};

  /* Seed default reserved usernames (idempotent) */
  {
    static const char *system_names[] = {
        "admin",       "root",     "system",     "api",       "auth",
        "login",       "register", "support",    "help",      "info",
        "security",    "noreply",  "postmaster", "webmaster", "forgo",
        "forgo_admin", NULL,
    };
    for (int i = 0; system_names[i]; i++) {
      ForgoAuthStoreReservedUsername r;
      memset(&r, 0, sizeof(r));
      snprintf(r.username, sizeof(r.username), "%s", system_names[i]);
      snprintf(r.reason, sizeof(r.reason), "system");
      r.created_at = time(NULL);
      r.occupied = 1;
      g_store->ops->add_reserved_username(g_store, &r); /* ok if exists */
    }
  }

  /* Determine worker count: CLI > env > default (1) */
  int num_workers = 1;
  {
    const char *wenv = getenv("FORGO_AUTH_WORKERS");
    if (wenv && *wenv && forgo_auth_config_number(wenv, &num_workers) != 0) {
      fprintf(stderr, "forgo: ERROR: FORGO_AUTH_WORKERS must be a number\n");
      return 1;
    }
  }
  if (args.workers > 0) {
    num_workers = args.workers;
  }
  if (num_workers < 1) {
    num_workers = 1;
  }
  if (num_workers > MAX_WORKERS) {
    num_workers = MAX_WORKERS;
  }
  if (num_workers > 1 && store_is_memory()) {
    fprintf(stderr, "forgo-auth-server: one worker, as the memory store can't "
                    "be shared\n");
    num_workers = 1;
  }

  /* Banner */
#ifndef FORGO_VERSION
#define FORGO_VERSION "dev"
#endif
  fprintf(stderr, "\n");
  fprintf(stderr, "  \033[1mforgo\033[0m %s\n", FORGO_VERSION);
  fprintf(stderr, "  \033[2mOAuth 2.0 Authorization Server\033[0m\n");
  if (args.dev) {
    fprintf(stderr, "  \033[1;33m--dev mode (NOT FOR PRODUCTION)\033[0m\n");
  }
  fprintf(stderr, "\n");
  fprintf(stderr, "  %-14s %s\n", "issuer", g_config.issuer);
  fprintf(stderr, "  %-14s %d\n", "port", g_config.port);
  /* The address of a database may have its password */
  const char *uri = store_is_memory() ? "memory" : g_config.store_uri;
  char shown[FORGO_AUTH_CONFIG_MAX_URI];
  snprintf(shown, sizeof(shown), "%s", uri);
  if (strncmp(uri, "postgres", 8) == 0) {
    /* Before the @, or among what follows the ? */
    shown[strcspn(shown, "?")] = '\0';
    const char *host = strrchr(shown, '@');
    fprintf(stderr, "  %-14s postgres://...%s\n", "store", host ? host : "");
  } else {
    fprintf(stderr, "  %-14s %.200s\n", "store", shown);
  }
  fprintf(stderr, "  %-14s %s\n", "algorithm", "EdDSA (Ed25519)");
  fprintf(stderr, "  %-14s %s\n", "key",
          pem && *pem                ? "from env"
          : g_config.privkey_path[0] ? g_config.privkey_path
          : g_config.keyring_path[0] ? "(keyring)"
                                     : "(auto-generated)");
  fprintf(stderr, "  %-14s %s\n", "encryption",
          getenv("FORGO_AUTH_ENCRYPTION_KEY") ? "from env"
                                              : "(auto-generated)");
  if (args.dev &&
      strcmp(g_config.admin_token, FORGO_AUTH_DEV_ADMIN_TOKEN) == 0) {
    /* Only echo the well-known dev token. A token supplied via env or config
       is a real secret even under --dev and must not reach logs. */
    fprintf(stderr, "  %-14s %s\n", "admin_token", g_config.admin_token);
  } else {
    fprintf(stderr, "  %-14s %s\n", "admin",
            g_config.admin_token[0] ? "enabled" : "disabled (no token)");
  }
  fprintf(stderr, "  %-14s %d\n", "workers", num_workers);
  if (g_config.keyring_path[0])
    fprintf(stderr, "  %-14s %s\n", "keyring", g_config.keyring_path);
  if (g_dev_assets_path)
    fprintf(stderr, "  %-14s %s\n", "dev-assets", g_dev_assets_path);
  fprintf(stderr, "\n");

  if (args.dev) {
    fprintf(stderr, "  admin login: %s/admin/login\n", g_config.issuer);
    fprintf(stderr, "\n");
  }


  /* Set up socket */
  int sock = socket(AF_INET, SOCK_STREAM, 0);
  if (sock < 0) {
    perror("socket");
    forgo_auth_oauth_destroy(g_srv);
    return 1;
  }

  int opt = 1;
  setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

  struct sockaddr_in addr = {
      .sin_family = AF_INET,
      .sin_port = htons((uint16_t)g_config.port),
      .sin_addr = {.s_addr = htonl(INADDR_ANY)},
  };
  if (g_config.bind[0] &&
      inet_pton(AF_INET, g_config.bind, &addr.sin_addr) != 1) {
    fprintf(stderr, "forgo: ERROR: --bind needs an IPv4 address: %s\n",
            g_config.bind);
    return 1;
  }

  /* If the supervisor was killed, its workers have the port until they notice */
  int bound = -1;
  for (int tries = 0; tries < 10; tries++) {
    bound = bind(sock, (struct sockaddr *)&addr, sizeof(addr));
    if (bound == 0 || errno != EADDRINUSE)
      break;
    if (tries == 0)
      fprintf(stderr, "forgo: port %d is in use: waiting for it\n",
              g_config.port);
    sleep(1);
  }
  if (bound < 0) {
    perror("bind");
    close(sock);
    forgo_auth_oauth_destroy(g_srv);
    return 1;
  }

  if (listen(sock, SOMAXCONN) < 0) {
    perror("listen");
    close(sock);
    forgo_auth_oauth_destroy(g_srv);
    return 1;
  }

  /* Signal handling */
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = sighandler;
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);

  struct sigaction sa_hup;
  memset(&sa_hup, 0, sizeof(sa_hup));
  sa_hup.sa_handler = sighup_handler;
  sigaction(SIGHUP, &sa_hup, NULL);
  /* A client that leaves early is an error of write(), not the end */
  signal(SIGPIPE, SIG_IGN);

  fprintf(stderr, "  Listening on port %d ... (Ctrl-C to stop)\n\n",
          g_config.port);

  /* ================================================================= */
  /*  Pre-fork workers                                                  */
  /* ================================================================= */

  pid_t worker_pids[MAX_WORKERS];
  memset(worker_pids, 0, sizeof(worker_pids));
  time_t started_at[MAX_WORKERS] = {0};

  if (num_workers > 1) {
    /* Only the workers have the store open from here on */
    g_supervisor = getpid();
    g_store->ops->disconnect(g_store);
    for (int i = 0; i < num_workers; i++) {
      pid_t pid = fork();
      if (pid < 0) {
        perror("fork");
        /* Kill already-forked children */
        for (int j = 0; j < i; j++)
          kill(worker_pids[j], SIGTERM);
        close(sock);
        forgo_auth_oauth_destroy(g_srv);
        g_store->ops->destroy(g_store);
        return 1;
      }
      if (pid == 0) {
        /* Child: break out to accept loop */
        worker_started(0);
        goto accept_loop;
      }
      worker_pids[i] = pid;
      started_at[i] = time(NULL);
      fprintf(stderr, "  Worker %d started (pid %d)\n", i, (int)pid);
    }
    fprintf(stderr, "\n");

    /* Parent: supervisor loop -- manage children, restart crashes */
    int reloaded = 0;
    while (running) {
      /* On every round: a signal that comes while a worker is restarted, or
         just before the wait, must not be lost */
      if (reload_requested) {
        reload_requested = 0;
        reloaded = 1;
        for (int i = 0; i < num_workers; i++) {
          if (worker_pids[i] > 0)
            kill(worker_pids[i], SIGHUP);
        }
        fprintf(stderr, "  SIGHUP: forwarded to %d workers\n", num_workers);
      }
      int status;
      pid_t exited = waitpid(-1, &status, WNOHANG);
      if (exited == 0) {
        sleep(1); /* a signal ends it */
        continue;
      }
      if (exited < 0) {
        if (errno == EINTR)
          continue;
        break;
      }
      if (!running)
        break;

      /* Find and restart the crashed worker */
      for (int i = 0; i < num_workers; i++) {
        if (worker_pids[i] == exited) {
          fprintf(stderr,
                  "  Worker %d (pid %d) exited (status %d), "
                  "restarting\n",
                  i, (int)exited, WEXITSTATUS(status));
          worker_pids[i] = 0;
          if (time(NULL) - started_at[i] < 2)
            sleep(1); /* not over and over */
          pid_t pid;
          while ((pid = fork()) < 0 && running) {
            perror("fork");
            sleep(1);
          }
          if (pid == 0) {
            worker_started(reloaded);
            goto accept_loop;
          }
          if (pid > 0) {
            worker_pids[i] = pid;
            started_at[i] = time(NULL);
          }
          break;
        }
      }
    }

    /* Graceful shutdown: signal all children */
    for (int i = 0; i < num_workers; i++) {
      if (worker_pids[i] > 0)
        kill(worker_pids[i], SIGTERM);
    }
    for (int i = 0; i < num_workers; i++) {
      if (worker_pids[i] > 0)
        waitpid(worker_pids[i], NULL, 0);
    }

    fprintf(stderr, "\nSupervisor shutting down...\n");
    close(sock);
    forgo_auth_oauth_destroy(g_srv);
    g_store->ops->destroy(g_store);
    return 0;
  }

accept_loop:
  /* All workers in multi-process mode, or single process */
  g_http = forgo_http_server_create(
      sock, &(ForgoHttpServerOptions){.handle = handle_request,
                                      .stream_closed = sse_closed,
                                      .max_connections = connection_limit()});
  if (!g_http) {
    perror("forgo-auth-server");
    return 1;
  }
  time_t last_heartbeat = time(NULL), last_stats = last_heartbeat;
  /* Workers take turns, more or less */
  time_t next_purge = last_heartbeat + 10 + getpid() % PURGE_SEC;
  while (running) {
    /* Check for SIGHUP reload */
    if (reload_requested) {
      reload_requested = 0;

      char json[FORGO_AUTH_ADMIN_MAX_JSON];
      int rc = reload_config(1, json, sizeof(json));
      fprintf(stderr, "  SIGHUP: config reload %s\n",
              rc == 200 ? "ok" : "failed");

      g_keyring_stamp = (ForgoAuthKeyringStamp){0};
      g_keyring_failed_at = 0;
    }

    /* A worker doesn't outlive its supervisor */
    if (g_supervisor && getppid() != g_supervisor)
      break;
    reap_mail();

    /* At most this long, as the above needs a look now and then */
    forgo_http_server_poll(g_http, 2000);

    time_t now = time(NULL);
    if (now - last_heartbeat >= SSE_HEARTBEAT_SEC) {
      last_heartbeat = now;
      sse_check_sessions();
      sse_broadcast_heartbeat();
      user_sse_broadcast_heartbeat();
    }
    if (now - last_stats >= SSE_STATS_INTERVAL_SEC) {
      last_stats = now;
      sse_broadcast_stats();
    }
    if (now >= next_purge) {
      next_purge = now + PURGE_SEC;
      if (g_store->ops->purge(g_store, now) < 0)
        fprintf(stderr, "forgo-auth-server: expired records weren't deleted\n");
    }
  }

  /* Finish what has been answered */
  forgo_http_server_stop(g_http);
  for (time_t end = time(NULL) + 5;
       forgo_http_server_pending(g_http) > 0 && time(NULL) < end;)
    forgo_http_server_poll(g_http, 100);

  fprintf(stderr, "\nShutting down...\n");
  forgo_http_server_destroy(g_http);
  close(sock);
  forgo_auth_oauth_destroy(g_srv);
  /* Store is destroyed by forgo_auth_oauth_destroy if owned, but we passed it
   * externally */
  g_store->ops->destroy(g_store);
  return 0;
}
