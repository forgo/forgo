/*
 * forgo-auth — Unified CLI for forgo-auth-server.
 *
 * Admin, device flow, and JWT decode in a single binary.
 *
 * Usage:
 *   forgo-auth [--server URL] [--token TOKEN] <command> [args...]
 *
 * Commands:
 *   health / ready / config reload         Server status
 *   clients  list|get|add|delete           Client CRUD
 *   domains  list|get|add|delete           Domain CRUD
 *   scopes   list|add|delete --domain <d>  Scope CRUD (domain-scoped)
 *   roles    list|add|delete --domain <d>  Role CRUD (domain-scoped)
 *   token    <jwt> | -                     Decode/inspect JWT
 *   device   [--client ID] [--scope S]     Device authorization flow
 */

#define _GNU_SOURCE

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>
#include <netdb.h>

#include "forgo_qr.h"
#include "forgo_crypto.h"
#include "forgo_auth_util.h"
#include "forgo_base64url.h"
#include "forgo_json.h"

#ifndef FORGO_VERSION
#define FORGO_VERSION "dev"
#endif

/* ========================================================================= */
/*  Global state                                                             */
/* ========================================================================= */

static char g_local[40] = "http://localhost:8080";
static const char *g_server = g_local;
static const char *g_token = NULL;
static int g_color = 1;

#define C_RESET (g_color ? "\033[0m" : "")
#define C_BOLD (g_color ? "\033[1m" : "")
#define C_DIM (g_color ? "\033[2m" : "")
#define C_CYAN (g_color ? "\033[36m" : "")
#define C_GREEN (g_color ? "\033[32m" : "")
#define C_RED (g_color ? "\033[31m" : "")
#define C_YELLOW (g_color ? "\033[33m" : "")
#define C_BLUE (g_color ? "\033[34m" : "")

#define BUF_SIZE 16384

/* ========================================================================= */
/*  HTTP client                                                              */
/* ========================================================================= */

/* Append to a text of cap bytes. What doesn't fit isn't sent cut off: a path
   without its end could name something else. */
__attribute__((format(printf, 3, 0))) static void
vadd(char *text, size_t cap, const char *fmt, va_list ap) {
  size_t len = strlen(text);
  int n = vsnprintf(text + len, cap - len, fmt, ap);
  if (n < 0 || (size_t)n >= cap - len) {
    fprintf(stderr, "forgo-auth: an argument is too long\n");
    exit(1);
  }
}

__attribute__((format(printf, 3, 4))) static void add(char *text, size_t cap,
                                                      const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vadd(text, cap, fmt, ap);
  va_end(ap);
}

/* The same, from the start */
__attribute__((format(printf, 3, 4))) static void put(char *text, size_t cap,
                                                      const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  text[0] = '\0';
  vadd(text, cap, fmt, ap);
  va_end(ap);
}

static int parse_url(const char *url, char *host, size_t hcap, int *port,
                     char *path, size_t pcap) {
  const char *p = url;
  if (strncmp(p, "http://", 7) == 0)
    p += 7;
  const char *colon = strchr(p, ':');
  const char *slash = strchr(p, '/');

  if (colon && (!slash || colon < slash)) {
    size_t hlen = (size_t)(colon - p);
    if (hlen >= hcap)
      hlen = hcap - 1;
    memcpy(host, p, hlen);
    host[hlen] = '\0';
    *port = atoi(colon + 1);
    if (slash)
      snprintf(path, pcap, "%s", slash);
    else
      snprintf(path, pcap, "/");
  } else if (slash) {
    size_t hlen = (size_t)(slash - p);
    if (hlen >= hcap)
      hlen = hcap - 1;
    memcpy(host, p, hlen);
    host[hlen] = '\0';
    *port = 80;
    snprintf(path, pcap, "%s", slash);
  } else {
    snprintf(host, hcap, "%s", p);
    *port = 80;
    snprintf(path, pcap, "/");
  }
  return 0;
}

static int http_request(const char *method, const char *api_path,
                        const char *body, char *resp, size_t rcap) {
  char host[256], base_path[256];
  int port;
  if (parse_url(g_server, host, sizeof(host), &port, base_path,
                sizeof(base_path)) != 0)
    return -1;

  char full_path[512];
  if (strcmp(base_path, "/") == 0)
    put(full_path, sizeof(full_path), "%s", api_path);
  else
    put(full_path, sizeof(full_path), "%s%s", base_path, api_path);

  char port_str[8];
  snprintf(port_str, sizeof(port_str), "%d", port);
  struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM};
  struct addrinfo *res0;
  if (getaddrinfo(host, port_str, &hints, &res0) != 0) {
    fprintf(stderr, "forgo-auth: cannot resolve %s\n", host);
    return -1;
  }

  int sock = -1;
  for (struct addrinfo *r = res0; r; r = r->ai_next) {
    sock = socket(r->ai_family, r->ai_socktype, r->ai_protocol);
    if (sock < 0)
      continue;
    if (connect(sock, r->ai_addr, r->ai_addrlen) == 0)
      break;
    close(sock);
    sock = -1;
  }
  freeaddrinfo(res0);
  if (sock < 0) {
    fprintf(stderr, "forgo-auth: cannot connect to %s:%d\n", host, port);
    return -1;
  }

  char req[BUF_SIZE];
  if (body && *body) {
    put(req, sizeof(req),
        "%s %s HTTP/1.1\r\n"
        "Host: %s:%d\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "%s%s%s"
        "Connection: close\r\n\r\n%s",
        method, full_path, host, port, strlen(body),
        g_token ? "Authorization: Bearer " : "", g_token ? g_token : "",
        g_token ? "\r\n" : "", body);
  } else {
    put(req, sizeof(req),
        "%s %s HTTP/1.1\r\n"
        "Host: %s:%d\r\n"
        "%s%s%s"
        "Connection: close\r\n\r\n",
        method, full_path, host, port, g_token ? "Authorization: Bearer " : "",
        g_token ? g_token : "", g_token ? "\r\n" : "");
  }

  size_t rlen = strlen(req);
  if (write(sock, req, rlen) != (ssize_t)rlen) {
    close(sock);
    return -1;
  }

  size_t total = 0;
  while (total < rcap - 1) {
    ssize_t n = read(sock, resp + total, rcap - 1 - total);
    if (n <= 0)
      break;
    total += (size_t)n;
  }
  resp[total] = '\0';
  close(sock);

  int status = 0;
  if (strncmp(resp, "HTTP/", 5) == 0) {
    const char *sp = strchr(resp, ' ');
    if (sp)
      status = atoi(sp + 1);
  }
  char *body_start = strstr(resp, "\r\n\r\n");
  if (body_start) {
    body_start += 4;
    memmove(resp, body_start, strlen(body_start) + 1);
  }
  return status;
}

/* HTTP POST with form body (for device flow) */
static int http_post_form(const char *api_path, const char *form_body,
                          char *resp, size_t rcap) {
  char host[256], base_path[256];
  int port;
  if (parse_url(g_server, host, sizeof(host), &port, base_path,
                sizeof(base_path)) != 0)
    return -1;

  char full_path[512];
  if (strcmp(base_path, "/") == 0)
    put(full_path, sizeof(full_path), "%s", api_path);
  else
    put(full_path, sizeof(full_path), "%s%s", base_path, api_path);

  char port_str[8];
  snprintf(port_str, sizeof(port_str), "%d", port);
  struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM};
  struct addrinfo *res0;
  if (getaddrinfo(host, port_str, &hints, &res0) != 0)
    return -1;

  int sock = -1;
  for (struct addrinfo *r = res0; r; r = r->ai_next) {
    sock = socket(r->ai_family, r->ai_socktype, r->ai_protocol);
    if (sock < 0)
      continue;
    if (connect(sock, r->ai_addr, r->ai_addrlen) == 0)
      break;
    close(sock);
    sock = -1;
  }
  freeaddrinfo(res0);
  if (sock < 0)
    return -1;

  char req[4096];
  put(req, sizeof(req),
      "POST %s HTTP/1.0\r\n"
      "Host: %s:%d\r\n"
      "Content-Type: application/x-www-form-urlencoded\r\n"
      "Content-Length: %zu\r\n"
      "Connection: close\r\n\r\n%s",
      full_path, host, port, strlen(form_body), form_body);

  size_t rlen = strlen(req);
  if (write(sock, req, rlen) != (ssize_t)rlen) {
    close(sock);
    return -1;
  }

  size_t total = 0;
  while (total < rcap - 1) {
    ssize_t n = read(sock, resp + total, rcap - 1 - total);
    if (n <= 0)
      break;
    total += (size_t)n;
  }
  resp[total] = '\0';
  close(sock);

  int status = 0;
  if (strncmp(resp, "HTTP/", 5) == 0) {
    const char *sp = strchr(resp, ' ');
    if (sp)
      status = atoi(sp + 1);
  }
  char *body_start = strstr(resp, "\r\n\r\n");
  if (body_start) {
    body_start += 4;
    memmove(resp, body_start, strlen(body_start) + 1);
  }
  return status;
}

static void print_result(int status, const char *resp) {
  if (status < 0) {
    fprintf(stderr, "forgo-auth: failed to connect to %s\n", g_server);
    exit(1);
  }
  printf("%s\n", resp);
  exit(status >= 200 && status < 300 ? 0 : 1);
}

/* Minimal JSON string extract (for device flow — no lib dependency path) */
static const char *jstr(const char *json, const char *key, char *out,
                        size_t sz) {
  char needle[128];
  snprintf(needle, sizeof(needle), "\"%s\"", key);
  const char *p = strstr(json, needle);
  if (!p)
    return NULL;
  p += strlen(needle);
  while (*p == ' ' || *p == ':')
    p++;
  if (*p == '"') {
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i < sz - 1)
      out[i++] = *p++;
    out[i] = '\0';
    return out;
  }
  return NULL;
}

static int jint(const char *json, const char *key) {
  char needle[128];
  snprintf(needle, sizeof(needle), "\"%s\"", key);
  const char *p = strstr(json, needle);
  if (!p)
    return -1;
  p += strlen(needle);
  while (*p == ' ' || *p == ':')
    p++;
  return atoi(p);
}

/* ========================================================================= */
/*  Admin commands                                                           */
/* ========================================================================= */

static void cmd_health(void) {
  char resp[BUF_SIZE];
  print_result(http_request("GET", "/api/v1/health", NULL, resp, sizeof(resp)),
               resp);
}

static void cmd_ready(void) {
  char resp[BUF_SIZE];
  print_result(http_request("GET", "/api/v1/ready", NULL, resp, sizeof(resp)),
               resp);
}

static void cmd_config_reload(void) {
  char resp[BUF_SIZE];
  print_result(
      http_request("POST", "/api/v1/config/reload", NULL, resp, sizeof(resp)),
      resp);
}

/* -- Clients -------------------------------------------------------------- */

static void cmd_clients_list(void) {
  char resp[BUF_SIZE];
  print_result(http_request("GET", "/api/v1/clients", NULL, resp, sizeof(resp)),
               resp);
}

static void cmd_clients_get(const char *id) {
  char path[256];
  put(path, sizeof(path), "/api/v1/clients/%s", id);
  char resp[BUF_SIZE];
  print_result(http_request("GET", path, NULL, resp, sizeof(resp)), resp);
}

static void cmd_clients_add(int argc, char **argv) {
  const char *id = NULL, *secret = NULL, *redirect = NULL;
  const char *domain = NULL;
  for (int i = 0; i < argc; i++) {
    if (strcmp(argv[i], "--id") == 0 && i + 1 < argc)
      id = argv[++i];
    else if (strcmp(argv[i], "--secret") == 0 && i + 1 < argc)
      secret = argv[++i];
    else if (strcmp(argv[i], "--redirect") == 0 && i + 1 < argc)
      redirect = argv[++i];
    else if (strcmp(argv[i], "--domain") == 0 && i + 1 < argc)
      domain = argv[++i];
  }
  if (!id) {
    fprintf(stderr, "Usage: forgo-auth clients add --id <id> --domain <d> "
                    "[--secret <s>] [--redirect <uri>]\n");
    exit(1);
  }

  char body[1024];
  put(body, sizeof(body), "{\"client_id\":\"%s\"", id);
  if (secret)
    add(body, sizeof(body), ",\"client_secret\":\"%s\"", secret);
  if (redirect)
    add(body, sizeof(body), ",\"redirect_uri\":\"%s\"", redirect);
  if (domain)
    add(body, sizeof(body), ",\"domain_id\":\"%s\"", domain);
  add(body, sizeof(body), "}");

  char resp[BUF_SIZE];
  print_result(
      http_request("POST", "/api/v1/clients", body, resp, sizeof(resp)), resp);
}

static void cmd_clients_delete(const char *id) {
  char path[256];
  put(path, sizeof(path), "/api/v1/clients/%s", id);
  char resp[BUF_SIZE];
  print_result(http_request("DELETE", path, NULL, resp, sizeof(resp)), resp);
}

/* -- Domains -------------------------------------------------------------- */

static void cmd_domains_list(void) {
  char resp[BUF_SIZE];
  print_result(http_request("GET", "/api/v1/domains", NULL, resp, sizeof(resp)),
               resp);
}

static void cmd_domains_get(const char *id) {
  char path[256];
  put(path, sizeof(path), "/api/v1/domains/%s", id);
  char resp[BUF_SIZE];
  print_result(http_request("GET", path, NULL, resp, sizeof(resp)), resp);
}

static void cmd_domains_add(int argc, char **argv) {
  const char *id = NULL, *name = NULL, *audience = NULL;
  for (int i = 0; i < argc; i++) {
    if (strcmp(argv[i], "--id") == 0 && i + 1 < argc)
      id = argv[++i];
    else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc)
      name = argv[++i];
    else if (strcmp(argv[i], "--audience") == 0 && i + 1 < argc)
      audience = argv[++i];
  }
  if (!id || !name) {
    fprintf(stderr, "Usage: forgo-auth domains add --id <id> --name <name> "
                    "[--audience <url>]\n");
    exit(1);
  }

  char body[1024];
  put(body, sizeof(body), "{\"domain_id\":\"%s\",\"display_name\":\"%s\"", id,
      name);
  if (audience)
    add(body, sizeof(body), ",\"audience_url\":\"%s\"", audience);
  add(body, sizeof(body), "}");

  char resp[BUF_SIZE];
  print_result(
      http_request("POST", "/api/v1/domains", body, resp, sizeof(resp)), resp);
}

static void cmd_domains_delete(const char *id) {
  char path[256];
  put(path, sizeof(path), "/api/v1/domains/%s", id);
  char resp[BUF_SIZE];
  print_result(http_request("DELETE", path, NULL, resp, sizeof(resp)), resp);
}

/* -- Scopes (domain-scoped) ----------------------------------------------- */

static void cmd_scopes_list(int argc, char **argv) {
  const char *domain = NULL;
  for (int i = 0; i < argc; i++)
    if (strcmp(argv[i], "--domain") == 0 && i + 1 < argc)
      domain = argv[++i];
  if (!domain) {
    fprintf(stderr, "Usage: forgo-auth scopes list --domain <domain_id>\n");
    exit(1);
  }
  char path[256];
  put(path, sizeof(path), "/api/v1/scopes?domain_id=%s", domain);
  char resp[BUF_SIZE];
  print_result(http_request("GET", path, NULL, resp, sizeof(resp)), resp);
}

static void cmd_scopes_add(int argc, char **argv) {
  const char *name = NULL, *desc = NULL, *domain = NULL;
  for (int i = 0; i < argc; i++) {
    if (strcmp(argv[i], "--name") == 0 && i + 1 < argc)
      name = argv[++i];
    else if (strcmp(argv[i], "--desc") == 0 && i + 1 < argc)
      desc = argv[++i];
    else if (strcmp(argv[i], "--domain") == 0 && i + 1 < argc)
      domain = argv[++i];
  }
  if (!name || !domain) {
    fprintf(
        stderr,
        "Usage: forgo-auth scopes add --name <n> --domain <d> [--desc <d>]\n");
    exit(1);
  }
  char body[512];
  put(body, sizeof(body),
      "{\"name\":\"%s\",\"description\":\"%s\",\"domain_id\":\"%s\"}", name,
      desc ? desc : "", domain);
  char resp[BUF_SIZE];
  print_result(http_request("POST", "/api/v1/scopes", body, resp, sizeof(resp)),
               resp);
}

static void cmd_scopes_delete(int argc, char **argv) {
  const char *name = NULL, *domain = NULL;
  for (int i = 0; i < argc; i++) {
    if (argv[i][0] != '-' && !name)
      name = argv[i];
    else if (strcmp(argv[i], "--domain") == 0 && i + 1 < argc)
      domain = argv[++i];
  }
  if (!name || !domain) {
    fprintf(stderr,
            "Usage: forgo-auth scopes delete <name> --domain <domain_id>\n");
    exit(1);
  }
  char path[256];
  put(path, sizeof(path), "/api/v1/scopes/%s?domain_id=%s", name, domain);
  char resp[BUF_SIZE];
  print_result(http_request("DELETE", path, NULL, resp, sizeof(resp)), resp);
}

/* -- Roles (domain-scoped) ------------------------------------------------ */

static void cmd_roles_list(int argc, char **argv) {
  const char *domain = NULL;
  for (int i = 0; i < argc; i++)
    if (strcmp(argv[i], "--domain") == 0 && i + 1 < argc)
      domain = argv[++i];
  if (!domain) {
    fprintf(stderr, "Usage: forgo-auth roles list --domain <domain_id>\n");
    exit(1);
  }
  char path[256];
  put(path, sizeof(path), "/api/v1/roles?domain_id=%s", domain);
  char resp[BUF_SIZE];
  print_result(http_request("GET", path, NULL, resp, sizeof(resp)), resp);
}

static void cmd_roles_add(int argc, char **argv) {
  const char *name = NULL, *scopes = NULL, *domain = NULL;
  for (int i = 0; i < argc; i++) {
    if (strcmp(argv[i], "--name") == 0 && i + 1 < argc)
      name = argv[++i];
    else if (strcmp(argv[i], "--scopes") == 0 && i + 1 < argc)
      scopes = argv[++i];
    else if (strcmp(argv[i], "--domain") == 0 && i + 1 < argc)
      domain = argv[++i];
  }
  if (!name || !domain) {
    fprintf(stderr, "Usage: forgo-auth roles add --name <n> --domain <d> "
                    "--scopes \"s1 s2\"\n");
    exit(1);
  }

  /* Build scopes JSON array */
  char scopes_json[512];
  if (scopes && *scopes) {
    char buf[256];
    put(buf, sizeof(buf), "%s", scopes);
    put(scopes_json, sizeof(scopes_json), "[");
    int first = 1;
    char *saveptr = NULL;
    for (char *tok = strtok_r(buf, " ", &saveptr); tok;
         tok = strtok_r(NULL, " ", &saveptr)) {
      add(scopes_json, sizeof(scopes_json), "%s\"%s\"", first ? "" : ",", tok);
      first = 0;
    }
    add(scopes_json, sizeof(scopes_json), "]");
  } else {
    snprintf(scopes_json, sizeof(scopes_json), "[]");
  }

  char body[1024];
  put(body, sizeof(body),
      "{\"name\":\"%s\",\"scopes\":%s,\"domain_id\":\"%s\"}", name, scopes_json,
      domain);
  char resp[BUF_SIZE];
  print_result(http_request("POST", "/api/v1/roles", body, resp, sizeof(resp)),
               resp);
}

static void cmd_roles_delete(int argc, char **argv) {
  const char *name = NULL, *domain = NULL;
  for (int i = 0; i < argc; i++) {
    if (argv[i][0] != '-' && !name)
      name = argv[i];
    else if (strcmp(argv[i], "--domain") == 0 && i + 1 < argc)
      domain = argv[++i];
  }
  if (!name || !domain) {
    fprintf(stderr,
            "Usage: forgo-auth roles delete <name> --domain <domain_id>\n");
    exit(1);
  }
  char path[256];
  put(path, sizeof(path), "/api/v1/roles/%s?domain_id=%s", name, domain);
  char resp[BUF_SIZE];
  print_result(http_request("DELETE", path, NULL, resp, sizeof(resp)), resp);
}

/* ========================================================================= */
/*  Token decode command                                                     */
/* ========================================================================= */

static void json_pretty(const char *json, int indent) {
  int depth = indent, in_string = 0, escaped = 0;
  for (const char *p = json; *p; p++) {
    if (escaped) {
      putchar(*p);
      escaped = 0;
      continue;
    }
    if (*p == '\\' && in_string) {
      putchar(*p);
      escaped = 1;
      continue;
    }
    if (*p == '"') {
      in_string = !in_string;
      if (!in_string)
        printf("%s\"%s", C_RESET, C_RESET);
      else
        printf("%s\"", C_CYAN);
      continue;
    }
    if (in_string) {
      putchar(*p);
      continue;
    }
    switch (*p) {
    case '{':
    case '[':
      putchar(*p);
      depth++;
      printf("\n%*s", depth * 2, "");
      break;
    case '}':
    case ']':
      depth--;
      printf("\n%*s%c", depth * 2, "", *p);
      break;
    case ',':
      printf(",\n%*s", depth * 2, "");
      break;
    case ':':
      printf("%s: %s", C_DIM, C_RESET);
      break;
    case ' ':
    case '\n':
    case '\r':
    case '\t':
      break;
    default:
      if (*p == 't' || *p == 'f' || *p == 'n')
        printf("%s", C_YELLOW);
      else if (*p >= '0' && *p <= '9')
        printf("%s", C_GREEN);
      putchar(*p);
      if (p[1] == ',' || p[1] == '}' || p[1] == ']' || p[1] == '\0')
        printf("%s", C_RESET);
      break;
    }
  }
}

static int b64url_decode_jwt(const char *in, size_t in_len, uint8_t *out,
                             size_t out_cap, size_t *out_len) {
  char padded[4096];
  if (in_len >= sizeof(padded) - 4)
    return -1;
  memcpy(padded, in, in_len);
  size_t pad = (4 - (in_len % 4)) % 4;
  for (size_t i = 0; i < pad; i++)
    padded[in_len + i] = '=';
  padded[in_len + pad] = '\0';
  *out_len = forgo_base64url_decode(padded, out, out_cap);
  return (*out_len > 0 || in_len == 0) ? 0 : -1;
}

static void print_time_field(const char *label, long ts) {
  time_t t = (time_t)ts, now = time(NULL);
  long diff = (long)(t - now);
  char buf[64];
  struct tm *tm = gmtime(&t);
  strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S UTC", tm);
  printf("  %s%-6s%s %s", C_DIM, label, C_RESET, buf);
  if (diff > 0)
    printf(" %s(in %ldm %lds)%s", C_GREEN, diff / 60, diff % 60, C_RESET);
  else if (diff < 0)
    printf(" %s(%ldm %lds ago)%s", C_RED, (-diff) / 60, (-diff) % 60, C_RESET);
  else
    printf(" %s(now)%s", C_YELLOW, C_RESET);
  printf("\n");
}

static void cmd_token(const char *token_str) {
  const char *dot1 = strchr(token_str, '.');
  if (!dot1) {
    fprintf(stderr, "%sError:%s Not a valid JWT (no dots)\n", C_RED, C_RESET);
    exit(1);
  }
  const char *dot2 = strchr(dot1 + 1, '.');
  if (!dot2) {
    fprintf(stderr, "%sError:%s Not a valid JWT (only 1 dot)\n", C_RED,
            C_RESET);
    exit(1);
  }

  size_t header_b64_len = (size_t)(dot1 - token_str);
  size_t payload_b64_len = (size_t)(dot2 - dot1 - 1);
  size_t sig_b64_len = strlen(dot2 + 1);

  uint8_t header_raw[4096], payload_raw[8192], sig_raw[256];
  size_t header_len, payload_len, sig_len;

  if (b64url_decode_jwt(token_str, header_b64_len, header_raw,
                        sizeof(header_raw), &header_len) < 0) {
    fprintf(stderr, "%sError:%s Failed to decode header\n", C_RED, C_RESET);
    exit(1);
  }
  header_raw[header_len] = '\0';

  if (b64url_decode_jwt(dot1 + 1, payload_b64_len, payload_raw,
                        sizeof(payload_raw), &payload_len) < 0) {
    fprintf(stderr, "%sError:%s Failed to decode payload\n", C_RED, C_RESET);
    exit(1);
  }
  payload_raw[payload_len] = '\0';

  b64url_decode_jwt(dot2 + 1, sig_b64_len, sig_raw, sizeof(sig_raw), &sig_len);

  printf("\n%s%sHEADER%s\n", C_BOLD, C_BLUE, C_RESET);
  json_pretty((char *)header_raw, 0);
  printf("\n\n%s%sPAYLOAD%s\n", C_BOLD, C_BLUE, C_RESET);
  json_pretty((char *)payload_raw, 0);
  printf("\n");

  char iss[256] = {0}, sub[256] = {0}, scope[512] = {0}, jti[128] = {0},
       alg[32] = {0};
  forgo_json_find_string((char *)payload_raw, "iss", iss, sizeof(iss));
  forgo_json_find_string((char *)payload_raw, "sub", sub, sizeof(sub));
  forgo_json_find_string((char *)payload_raw, "scope", scope, sizeof(scope));
  forgo_json_find_string((char *)payload_raw, "jti", jti, sizeof(jti));
  forgo_json_find_string((char *)header_raw, "alg", alg, sizeof(alg));
  int iat = -1, exp_val = -1, nbf = -1;
  forgo_json_find_int((char *)payload_raw, "iat", &iat);
  forgo_json_find_int((char *)payload_raw, "exp", &exp_val);
  forgo_json_find_int((char *)payload_raw, "nbf", &nbf);

  printf("\n%s%sCLAIMS%s\n", C_BOLD, C_BLUE, C_RESET);
  if (alg[0])
    printf("  %s%-6s%s %s\n", C_DIM, "alg", C_RESET, alg);
  if (iss[0])
    printf("  %s%-6s%s %s\n", C_DIM, "iss", C_RESET, iss);
  if (sub[0])
    printf("  %s%-6s%s %s\n", C_DIM, "sub", C_RESET, sub);
  if (scope[0])
    printf("  %s%-6s%s %s\n", C_DIM, "scope", C_RESET, scope);
  if (jti[0])
    printf("  %s%-6s%s %s\n", C_DIM, "jti", C_RESET, jti);
  if (iat >= 0)
    print_time_field("iat", iat);
  if (exp_val >= 0)
    print_time_field("exp", exp_val);
  if (nbf >= 0)
    print_time_field("nbf", nbf);

  printf("\n%s%sSIGNATURE%s\n", C_BOLD, C_BLUE, C_RESET);
  printf("  %s%-6s%s %s (%zu bytes)\n", C_DIM, "alg", C_RESET,
         alg[0] ? alg : "unknown", sig_len);
  if (exp_val >= 0) {
    if ((time_t)exp_val < time(NULL))
      printf("  %s%-6s%s %sEXPIRED%s\n", C_DIM, "status", C_RESET, C_RED,
             C_RESET);
    else
      printf("  %s%-6s%s %sVALID%s\n", C_DIM, "status", C_RESET, C_GREEN,
             C_RESET);
  }
  printf("\n");
}

/* ========================================================================= */
/*  Device authorization command                                             */
/* ========================================================================= */

static void show_spinner(int frame) {
  const char *frames[] = {"\u280b", "\u2819", "\u2839", "\u2838", "\u283c",
                          "\u2834", "\u2826", "\u2827", "\u2807", "\u280f"};
  int n = (int)(sizeof(frames) / sizeof(frames[0]));
  printf("\r  %s%s%s %sWaiting for authorization...%s ", C_BLUE,
         frames[frame % n], C_RESET, C_DIM, C_RESET);
  fflush(stdout);
}

static void cmd_device(int argc, char **argv) {
  const char *client = "demo-cli";
  const char *scope = "api:read";
  for (int i = 0; i < argc; i++) {
    if (strcmp(argv[i], "--client") == 0 && i + 1 < argc)
      client = argv[++i];
    else if (strcmp(argv[i], "--scope") == 0 && i + 1 < argc)
      scope = argv[++i];
  }

  /* Step 1: Request device code */
  char form[512];
  put(form, sizeof(form), "client_id=%s&scope=%s", client, scope);
  char resp[4096] = {0};
  int status = http_post_form("/oauth/device/code", form, resp, sizeof(resp));
  if (status < 200 || status >= 300) {
    fprintf(stderr, "Error requesting device code (HTTP %d):\n%s\n", status,
            resp);
    exit(1);
  }

  char device_code[256] = {0}, user_code[32] = {0}, verification_uri[512] = {0};
  int interval = 5, expires_in = 1800;
  jstr(resp, "device_code", device_code, sizeof(device_code));
  jstr(resp, "user_code", user_code, sizeof(user_code));
  jstr(resp, "verification_uri", verification_uri, sizeof(verification_uri));
  int iv = jint(resp, "interval");
  if (iv > 0)
    interval = iv;
  int ex = jint(resp, "expires_in");
  if (ex > 0)
    expires_in = ex;

  if (!device_code[0] || !user_code[0]) {
    fprintf(stderr, "Invalid device code response:\n%s\n", resp);
    exit(1);
  }
  if (!verification_uri[0])
    snprintf(verification_uri, sizeof(verification_uri), "%s/oauth/device",
             g_server);

  /* Step 2: Display */
  int width = 52;
  printf("\n  %s", C_DIM);
  for (int i = 0; i < width; i++)
    printf("\u2500");
  printf("%s\n", C_RESET);

  const char *title = "Device Authorization";
  int pad = (width - (int)strlen(title)) / 2;
  printf("  ");
  for (int i = 0; i < pad; i++)
    printf(" ");
  printf("%s%s%s\n\n", C_BOLD, title, C_RESET);

  /* QR code */
  ForgoQR qr;
  if (forgo_qr_encode(&qr, verification_uri) == 0) {
    forgo_qr_print_utf8(&qr, stdout);
    printf("\n");
  }

  /* User code */
  int code_pad = (width - (int)strlen(user_code) - 4) / 2;
  printf("  ");
  for (int i = 0; i < code_pad; i++)
    printf(" ");
  printf("%s%s  %s  %s\n\n", C_BOLD, C_GREEN, user_code, C_RESET);

  printf("  %s1.%s Scan the QR code or open: %s%s%s\n", C_BOLD, C_RESET, C_CYAN,
         verification_uri, C_RESET);
  printf("  %s2.%s Enter the code shown above\n", C_BOLD, C_RESET);
  printf("  %s3.%s Approve the authorization request\n\n", C_BOLD, C_RESET);
  printf("  %sCode expires in %d minutes%s\n", C_DIM, expires_in / 60, C_RESET);

  printf("  %s", C_DIM);
  for (int i = 0; i < width; i++)
    printf("\u2500");
  printf("%s\n\n", C_RESET);
  printf("  %s%sWaiting for authorization...%s ", C_BLUE, C_DIM, C_RESET);
  fflush(stdout);

  /* Step 3: Poll */
  int frame = 0;
  time_t deadline = time(NULL) + expires_in;
  while (time(NULL) < deadline) {
    sleep((unsigned)interval);
    show_spinner(frame++);

    snprintf(
        form, sizeof(form),
        "grant_type=urn%%3Aietf%%3Aparams%%3Aoauth%%3Agrant-type%%3Adevice_code"
        "&device_code=%s&client_id=%s",
        device_code, client);
    status = http_post_form("/oauth/token", form, resp, sizeof(resp));

    if (status >= 200 && status < 300) {
      char access_token[2048] = {0}, token_type[32] = {0};
      jstr(resp, "access_token", access_token, sizeof(access_token));
      jstr(resp, "token_type", token_type, sizeof(token_type));
      int exp = jint(resp, "expires_in");
      printf("\r  %s\u2714%s Authorization successful!          \n\n", C_GREEN,
             C_RESET);
      printf("  %sAccess Token%s\n  %s%s%s\n\n", C_BOLD, C_RESET, C_DIM,
             access_token, C_RESET);
      printf("  %sType: %s  Expires in: %ds%s\n\n", C_DIM, token_type, exp,
             C_RESET);
      exit(0);
    }

    char error[64] = {0};
    jstr(resp, "error", error, sizeof(error));
    if (strcmp(error, "authorization_pending") == 0)
      continue;
    else if (strcmp(error, "slow_down") == 0) {
      interval += 5;
      continue;
    } else if (strcmp(error, "expired_token") == 0) {
      printf("\r  %s\u2718%s Device code expired.\n\n", C_RED, C_RESET);
      exit(1);
    } else if (strcmp(error, "access_denied") == 0) {
      printf("\r  %s\u2718%s Authorization denied.\n\n", C_RED, C_RESET);
      exit(1);
    } else if (error[0]) {
      printf("\r  %s\u2718%s Error: %s\n\n", C_RED, C_RESET, error);
      exit(1);
    }
  }
  printf("\r  %s\u2718%s Timed out waiting for authorization.\n\n", C_RED,
         C_RESET);
  exit(1);
}

/* ========================================================================= */
/*  Main                                                                     */
/* ========================================================================= */

static void usage(void) {
  fprintf(
      stderr,
      "Usage: forgo-auth [options] <command> [args...]\n"
      "\n"
      "Commands:\n"
      "  health                                  Check server health\n"
      "  ready                                   Check server readiness\n"
      "  config reload                           Reload config from file\n"
      "\n"
      "  clients list                            List all clients\n"
      "  clients get <id>                        Get client details\n"
      "  clients add --id <id> [--domain <d>]    Create client\n"
      "  clients delete <id>                     Delete client\n"
      "\n"
      "  domains list                            List all domains\n"
      "  domains get <id>                        Get domain details\n"
      "  domains add --id <id> --name <n>        Create domain\n"
      "  domains delete <id>                     Delete domain\n"
      "\n"
      "  scopes list --domain <d>                List scopes in domain\n"
      "  scopes add --name <n> --domain <d>      Create scope\n"
      "  scopes delete <name> --domain <d>       Delete scope\n"
      "\n"
      "  roles list --domain <d>                 List roles in domain\n"
      "  roles add --name <n> --domain <d>       Create role\n"
      "  roles delete <name> --domain <d>        Delete role\n"
      "\n"
      "  token <jwt>                             Decode and inspect JWT\n"
      "  token -                                 Read JWT from stdin\n"
      "\n"
      "  device [--client ID] [--scope SCOPE]    Device authorization flow\n"
      "\n"
      "Options:\n"
      "  --server URL     Server URL (default: http://localhost:8080, or the\n"
      "                   port in FORGO_AUTH_PORT)\n"
      "  --token TOKEN    Admin bearer token (or FORGO_AUTH_ADMIN_TOKEN env)\n"
      "  --no-color       Disable colored output\n"
      "  -v, --version    Show version\n"
      "  -h, --help       Show this help\n");
  exit(1);
}

int main(int argc, char **argv) {
  /* In a container, the server beside it */
  const char *port = getenv("FORGO_AUTH_PORT");
  if (port && *port && strlen(port) <= 5 &&
      strspn(port, "0123456789") == strlen(port))
    snprintf(g_local, sizeof(g_local), "http://localhost:%s", port);

  if (!isatty(STDERR_FILENO))
    g_color = 0;

  /* Parse global options, compact remaining args */
  char *cmd_argv[64];
  int cmd_argc = 0;

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--server") == 0 && i + 1 < argc)
      g_server = argv[++i];
    else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc)
      g_token = argv[++i];
    else if (strcmp(argv[i], "--no-color") == 0)
      g_color = 0;
    else if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--version") == 0) {
      fprintf(stderr, "forgo-auth %s\n", FORGO_VERSION);
      return 0;
    } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
      usage();
    } else {
      if (cmd_argc < 63)
        cmd_argv[cmd_argc++] = argv[i];
    }
  }
  cmd_argv[cmd_argc] = NULL;

  if (!g_token)
    g_token = getenv("FORGO_AUTH_ADMIN_TOKEN");

  if (cmd_argc < 1)
    usage();

  const char *cmd = cmd_argv[0];
  const char *sub = (cmd_argc > 1) ? cmd_argv[1] : NULL;

  /* -- Status commands -- */
  if (strcmp(cmd, "health") == 0)
    cmd_health();
  else if (strcmp(cmd, "ready") == 0)
    cmd_ready();
  else if (strcmp(cmd, "config") == 0 && sub && strcmp(sub, "reload") == 0)
    cmd_config_reload();

  /* -- Client CRUD -- */
  else if (strcmp(cmd, "clients") == 0) {
    if (!sub || strcmp(sub, "list") == 0)
      cmd_clients_list();
    else if (strcmp(sub, "get") == 0 && cmd_argc > 2)
      cmd_clients_get(cmd_argv[2]);
    else if (strcmp(sub, "add") == 0)
      cmd_clients_add(cmd_argc - 2, cmd_argv + 2);
    else if (strcmp(sub, "delete") == 0 && cmd_argc > 2)
      cmd_clients_delete(cmd_argv[2]);
    else
      usage();
  }

  /* -- Domain CRUD -- */
  else if (strcmp(cmd, "domains") == 0) {
    if (!sub || strcmp(sub, "list") == 0)
      cmd_domains_list();
    else if (strcmp(sub, "get") == 0 && cmd_argc > 2)
      cmd_domains_get(cmd_argv[2]);
    else if (strcmp(sub, "add") == 0)
      cmd_domains_add(cmd_argc - 2, cmd_argv + 2);
    else if (strcmp(sub, "delete") == 0 && cmd_argc > 2)
      cmd_domains_delete(cmd_argv[2]);
    else
      usage();
  }

  /* -- Scopes (domain-scoped) -- */
  else if (strcmp(cmd, "scopes") == 0) {
    if (!sub || strcmp(sub, "list") == 0)
      cmd_scopes_list(cmd_argc - 2, cmd_argv + 2);
    else if (strcmp(sub, "add") == 0)
      cmd_scopes_add(cmd_argc - 2, cmd_argv + 2);
    else if (strcmp(sub, "delete") == 0)
      cmd_scopes_delete(cmd_argc - 2, cmd_argv + 2);
    else
      usage();
  }

  /* -- Roles (domain-scoped) -- */
  else if (strcmp(cmd, "roles") == 0) {
    if (!sub || strcmp(sub, "list") == 0)
      cmd_roles_list(cmd_argc - 2, cmd_argv + 2);
    else if (strcmp(sub, "add") == 0)
      cmd_roles_add(cmd_argc - 2, cmd_argv + 2);
    else if (strcmp(sub, "delete") == 0)
      cmd_roles_delete(cmd_argc - 2, cmd_argv + 2);
    else
      usage();
  }

  /* -- Token decode -- */
  else if (strcmp(cmd, "token") == 0) {
    if (!sub) {
      fprintf(stderr, "Usage: forgo-auth token <jwt>\n");
      return 1;
    }
    if (strcmp(sub, "-") == 0) {
      static char stdin_buf[8192];
      size_t n = fread(stdin_buf, 1, sizeof(stdin_buf) - 1, stdin);
      stdin_buf[n] = '\0';
      while (n > 0 && (stdin_buf[n - 1] == '\n' || stdin_buf[n - 1] == '\r' ||
                       stdin_buf[n - 1] == ' '))
        stdin_buf[--n] = '\0';
      cmd_token(stdin_buf);
    } else {
      cmd_token(sub);
    }
  }

  /* -- Device flow -- */
  else if (strcmp(cmd, "device") == 0) {
    cmd_device(cmd_argc - 1, cmd_argv + 1);
  }

  else
    usage();

  return 0;
}
