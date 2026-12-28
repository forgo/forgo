/*
    forgo_auth_email.c
    ------------------
    Email delivery (webhook + raw SMTP) and HMAC-based stateless tokens.
*/

#define _POSIX_C_SOURCE 200809L

#include "forgo_auth_email.h"
#include "forgo_auth_util.h"
#include "forgo_crypto.h"
#include "forgo_json.h"
#include "forgo_base64url.h"

#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* ========================================================================= */
/*  Webhook delivery                                                         */
/* ========================================================================= */

static int send_webhook(const ForgoAuthEmailConfig *cfg, const char *type,
                        const char *to, const char *subject, const char *code,
                        const char *link, const char *user_id,
                        const char *username) {
  char body[2048];
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, body, sizeof(body));
  forgo_json_write_obj_open(&w);
  forgo_json_write_kv_str(&w, "type", type);
  forgo_json_write_kv_str(&w, "to", to);
  forgo_json_write_kv_str(&w, "subject", subject);
  if (code && *code)
    forgo_json_write_kv_str(&w, "code", code);
  if (link && *link)
    forgo_json_write_kv_str(&w, "link", link);
  if (user_id && *user_id)
    forgo_json_write_kv_str(&w, "user_id", user_id);
  if (username && *username)
    forgo_json_write_kv_str(&w, "username", username);
  forgo_json_write_obj_close(&w);
  if (!forgo_json_writer_ok(&w))
    return -1;

  if (!cfg->webhook_secret || !cfg->webhook_secret[0])
    return -1;
  uint8_t sig[32];
  char sig_hex[65];
  forgo_crypto_hmac_sha256((const uint8_t *)cfg->webhook_secret,
                           strlen(cfg->webhook_secret), (const uint8_t *)body,
                           strlen(body), sig);
  for (int i = 0; i < 32; i++)
    snprintf(sig_hex + i * 2, 3, "%02x", sig[i]);

  /* Parse URL: http://host:port/path */
  const char *url = cfg->webhook_url;
  if (!url || !*url)
    return -1;

  /* There is no TLS here. An https URL isn't sent to in plain text */
  if (strncmp(url, "http://", 7) != 0)
    return -1;
  url += 7;

  /* Extract host, port, path */
  char host[256] = {0};
  char port_str[8] = "80";
  const char *path = "/";

  const char *slash = strchr(url, '/');
  const char *colon = strchr(url, ':');
  if (colon && (!slash || colon < slash)) {
    size_t hlen = (size_t)(colon - url);
    if (hlen >= sizeof(host))
      hlen = sizeof(host) - 1;
    memcpy(host, url, hlen);
    host[hlen] = '\0';
    colon++;
    size_t plen = slash ? (size_t)(slash - colon) : strlen(colon);
    if (plen >= sizeof(port_str))
      plen = sizeof(port_str) - 1;
    memcpy(port_str, colon, plen);
    port_str[plen] = '\0';
  } else if (slash) {
    size_t hlen = (size_t)(slash - url);
    if (hlen >= sizeof(host))
      hlen = sizeof(host) - 1;
    memcpy(host, url, hlen);
    host[hlen] = '\0';
  } else {
    snprintf(host, sizeof(host), "%s", url);
  }
  if (slash)
    path = slash;

  /* Connect */
  struct addrinfo hints = {0}, *ai;
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(host, port_str, &hints, &ai) != 0)
    return -1;

  int fd = -1;
  for (struct addrinfo *rp = ai; rp; rp = rp->ai_next) {
    fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
    if (fd < 0)
      continue;
    if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0)
      break;
    close(fd);
    fd = -1;
  }
  freeaddrinfo(ai);
  if (fd < 0)
    return -1;

  /* Send HTTP POST */
  char req[4096];
  int rlen = snprintf(req, sizeof(req),
                      "POST %s HTTP/1.1\r\n"
                      "Host: %s\r\n"
                      "Content-Type: application/json\r\n"
                      "Content-Length: %zu\r\n"
                      "Connection: close\r\n"
                      "X-Forgo-Signature: %s\r\n"
                      "\r\n"
                      "%s",
                      path, host, strlen(body), sig_hex, body);

  if (rlen < 0 || (size_t)rlen >= sizeof(req)) {
    close(fd);
    return -1;
  }
  /* "HTTP/1.1 200": whether the receiver has it, only it can tell */
  char answer[32] = "";
  size_t got = 0;
  if (write(fd, req, (size_t)rlen) == rlen)
    while (got < 12) {
      ssize_t n = read(fd, answer + got, sizeof(answer) - 1 - got);
      if (n <= 0)
        break;
      got += (size_t)n;
    }
  close(fd);
  int status =
      got >= 12 && strncmp(answer, "HTTP/1.", 7) == 0 ? atoi(answer + 9) : 0;
  if (status >= 200 && status < 300)
    return 0;
  fprintf(stderr, "forgo_auth_email: the webhook answered %d\n", status);
  return -1;
}

/* ========================================================================= */
/*  Raw SMTP delivery                                                        */
/* ========================================================================= */

static int smtp_read_line(int fd, char *buf, size_t cap) {
  size_t pos = 0;
  while (pos < cap - 1) {
    ssize_t n = read(fd, buf + pos, 1);
    if (n <= 0)
      return -1;
    if (buf[pos] == '\n') {
      buf[pos + 1] = '\0';
      return atoi(buf); /* SMTP status code */
    }
    pos++;
  }
  buf[pos] = '\0';
  return atoi(buf);
}

static int smtp_send_line(int fd, const char *line) {
  size_t len = strlen(line);
  return (write(fd, line, len) == (ssize_t)len) ? 0 : -1;
}

static int send_smtp(const ForgoAuthEmailConfig *cfg, const char *to,
                     const char *subject, const char *text_body) {
  if (!cfg->smtp_host || !cfg->smtp_host[0])
    return -1;

  char port_str[8];
  snprintf(port_str, sizeof(port_str), "%d",
           cfg->smtp_port > 0 ? cfg->smtp_port : 25);

  struct addrinfo hints = {0}, *ai;
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(cfg->smtp_host, port_str, &hints, &ai) != 0)
    return -1;

  int fd = -1;
  for (struct addrinfo *rp = ai; rp; rp = rp->ai_next) {
    fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
    if (fd < 0)
      continue;
    if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0)
      break;
    close(fd);
    fd = -1;
  }
  freeaddrinfo(ai);
  if (fd < 0)
    return -1;

  char line[512];
  int rc;

  /* Read greeting */
  rc = smtp_read_line(fd, line, sizeof(line));
  if (rc != 220)
    goto fail;

  /* EHLO */
  smtp_send_line(fd, "EHLO localhost\r\n");
  rc = smtp_read_line(fd, line, sizeof(line));
  if (rc != 250)
    goto fail;
  /* Drain multi-line EHLO responses */
  while (line[3] == '-')
    if (smtp_read_line(fd, line, sizeof(line)) != 250)
      goto fail;

  /* MAIL FROM */
  char cmd[512];
  snprintf(cmd, sizeof(cmd), "MAIL FROM:<%s>\r\n",
           (cfg->smtp_from && cfg->smtp_from[0]) ? cfg->smtp_from
                                                 : "noreply@localhost");
  smtp_send_line(fd, cmd);
  rc = smtp_read_line(fd, line, sizeof(line));
  if (rc != 250)
    goto fail;

  /* RCPT TO */
  snprintf(cmd, sizeof(cmd), "RCPT TO:<%s>\r\n", to);
  smtp_send_line(fd, cmd);
  rc = smtp_read_line(fd, line, sizeof(line));
  if (rc != 250)
    goto fail;

  /* DATA */
  smtp_send_line(fd, "DATA\r\n");
  rc = smtp_read_line(fd, line, sizeof(line));
  if (rc != 354)
    goto fail;

  /* Headers + body */
  const char *from = cfg->smtp_from && cfg->smtp_from[0] ? cfg->smtp_from
                                                         : "noreply@localhost";
  const char *at = strrchr(from, '@');
  char data[2048], date[48], id[33];
  uint8_t bytes[16];
  time_t now = time(NULL);
  struct tm utc;
  if (forgo_crypto_random_bytes(bytes, sizeof(bytes)) != 0 ||
      !gmtime_r(&now, &utc))
    goto fail;
  for (int i = 0; i < 16; i++)
    snprintf(id + i * 2, 3, "%02x", bytes[i]);
  strftime(date, sizeof(date), "%a, %d %b %Y %H:%M:%S +0000", &utc);
  snprintf(data, sizeof(data),
           "Date: %s\r\n"
           "Message-ID: <%s@%.200s>\r\n"
           "From: %s\r\n"
           "To: %s\r\n"
           "Subject: %s\r\n"
           "Content-Type: text/plain; charset=utf-8\r\n"
           "\r\n"
           "%s\r\n"
           ".\r\n",
           date, id, at ? at + 1 : "localhost", from, to, subject, text_body);
  smtp_send_line(fd, data);
  rc = smtp_read_line(fd, line, sizeof(line));
  if (rc != 250)
    goto fail;

  /* QUIT */
  smtp_send_line(fd, "QUIT\r\n");
  close(fd);
  return 0;

fail:
  close(fd);
  return -1;
}

/* ========================================================================= */
/*  Public API: send email                                                   */
/* ========================================================================= */

int forgo_auth_email_send(const ForgoAuthEmailConfig *cfg, const char *type,
                          const char *to, const char *subject, const char *code,
                          const char *link, const char *user_id,
                          const char *username) {
  /* The address goes into mail commands and headers as it is */
  if (!cfg || !to || !forgo_auth_util_is_email(to))
    return -1;

  /* Try webhook first */
  if (cfg->webhook_url && cfg->webhook_url[0]) {
    return send_webhook(cfg, type, to, subject, code, link, user_id, username);
  }

  /* Fall back to SMTP */
  if (cfg->smtp_host && cfg->smtp_host[0]) {
    /* Build plain-text body */
    char body[1024];
    int n = 0;
    if (code && *code)
      n += snprintf(body + n, sizeof(body) - (size_t)n,
                    "Your verification code: %s\n\n", code);
    if (link && *link)
      n += snprintf(body + n, sizeof(body) - (size_t)n,
                    "Click here to continue: %s\n\n", link);
    if (n == 0)
      snprintf(body, sizeof(body), "This is a notification from forgo.\n");
    return send_smtp(cfg, to, subject ? subject : "forgo notification", body);
  }

  /* No delivery method configured — log to stderr for local dev */
  fprintf(stderr,
          "\n┌─── forgo email (no delivery method configured) ───\n"
          "│ To:      %s\n"
          "│ Subject: %s\n",
          to, subject ? subject : "(none)");
  if (code && *code)
    fprintf(stderr, "│ Code:    %s\n", code);
  if (link && *link)
    fprintf(stderr, "│ Link:    %s\n", link);
  fprintf(stderr,
          "│\n"
          "│ Configure FORGO_AUTH_EMAIL_WEBHOOK or FORGO_AUTH_SMTP_HOST\n"
          "│ to send real emails.\n"
          "└──────────────────────────────────────────────────\n\n");
  return 0;
}

/* ========================================================================= */
/*  HMAC-based stateless tokens                                              */
/* ========================================================================= */

/*
 * Token format (before base64url encoding):
 *   user_id:purpose:expires_unix:HMAC-SHA256(key, user_id:purpose:expires_unix:email_hash_hex)
 *
 * The colon-delimited prefix is plaintext; the last segment is the hex HMAC.
 */

size_t forgo_auth_email_token_generate(const char *user_id, const char *purpose,
                                       const uint8_t email_hash[32], int ttl,
                                       const uint8_t key[32], char *out,
                                       size_t out_cap) {
  if (!user_id || !purpose || !key || !out || out_cap < 64)
    return 0;

  time_t expires = time(NULL) + ttl;

  /* Build signing input: user_id:purpose:expires:email_hash_hex */
  char email_hex[65];
  for (int i = 0; i < 32; i++)
    snprintf(email_hex + i * 2, 3, "%02x", email_hash[i]);

  char signing_input[512];
  int slen = snprintf(signing_input, sizeof(signing_input), "%s:%s:%lld:%s",
                      user_id, purpose, (long long)expires, email_hex);
  if (slen <= 0 || (size_t)slen >= sizeof(signing_input))
    return 0;

  /* Compute HMAC */
  uint8_t mac[32];
  forgo_crypto_hmac_sha256(key, 32, (const uint8_t *)signing_input,
                           (size_t)slen, mac);

  /* Build token: user_id:purpose:expires:mac_hex */
  char mac_hex[65];
  for (int i = 0; i < 32; i++)
    snprintf(mac_hex + i * 2, 3, "%02x", mac[i]);

  char token_plain[512];
  int tlen = snprintf(token_plain, sizeof(token_plain), "%s:%s:%lld:%s",
                      user_id, purpose, (long long)expires, mac_hex);
  if (tlen <= 0 || (size_t)tlen >= sizeof(token_plain))
    return 0;

  /* Base64url encode */
  return forgo_base64url_encode((const uint8_t *)token_plain, (size_t)tlen, out,
                                out_cap);
}

int forgo_auth_email_token_validate(const char *token,
                                    const char *expected_purpose,
                                    const uint8_t email_hash[32],
                                    const uint8_t key[32], char *user_id_out,
                                    size_t user_id_cap) {
  if (!token || !expected_purpose || !key)
    return -1;

  /* Decode base64url */
  uint8_t decoded[512];
  size_t dlen = forgo_base64url_decode(token, decoded, sizeof(decoded) - 1);
  if (dlen == 0)
    return -1;
  decoded[dlen] = '\0';
  char *plain = (char *)decoded;

  /* Parse: user_id:purpose:expires:mac_hex */
  char *p1 = strchr(plain, ':');
  if (!p1)
    return -1;
  *p1 = '\0';
  char *uid = plain;
  char *p2 = strchr(p1 + 1, ':');
  if (!p2)
    return -1;
  *p2 = '\0';
  char *purpose = p1 + 1;
  char *p3 = strchr(p2 + 1, ':');
  if (!p3)
    return -1;
  *p3 = '\0';
  char *expires_str = p2 + 1;
  char *mac_hex = p3 + 1;

  /* Verify purpose */
  if (strcmp(purpose, expected_purpose) != 0)
    return -1;

  /* Check expiry */
  long long expires = atoll(expires_str);
  if ((time_t)expires < time(NULL))
    return -1;

  /* Recompute HMAC */
  char email_hex[65];
  for (int i = 0; i < 32; i++)
    snprintf(email_hex + i * 2, 3, "%02x", email_hash[i]);

  char signing_input[512];
  int slen = snprintf(signing_input, sizeof(signing_input), "%s:%s:%s:%s", uid,
                      expected_purpose, expires_str, email_hex);
  if (slen <= 0 || (size_t)slen >= sizeof(signing_input))
    return -1;

  uint8_t expected_mac[32];
  forgo_crypto_hmac_sha256(key, 32, (const uint8_t *)signing_input,
                           (size_t)slen, expected_mac);

  char expected_hex[65];
  for (int i = 0; i < 32; i++)
    snprintf(expected_hex + i * 2, 3, "%02x", expected_mac[i]);

  /* Constant-time compare */
  if (strlen(mac_hex) != 64)
    return -1;
  if (forgo_auth_util_constant_time_compare(mac_hex, expected_hex, 64) != 0)
    return -1;

  /* Output user_id */
  if (user_id_out && user_id_cap > 0)
    snprintf(user_id_out, user_id_cap, "%s", uid);

  return 0;
}
