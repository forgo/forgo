/*
    forgo_http_server.c
    -------------------
    See forgo_http_server.h.
*/

#define _GNU_SOURCE

#include "forgo_http_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define FINISH_SEC 2 /* for a client to close, once it has its response */

/* ========================================================================= */
/*  Requests                                                                 */
/* ========================================================================= */

/* The value of a header line if it has this name, or NULL. */
static char *header_value(char *line, const char *name) {
  size_t n = strlen(name);
  if (strncasecmp(line, name, n) != 0 || line[n] != ':')
    return NULL;
  char *v = line + n + 1;
  v += strspn(v, " \t");
  size_t len = strlen(v);
  while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t'))
    v[--len] = '\0';
  return v;
}

/* The length in a Content-Length header, or -1. */
static int parse_length(const char *v) {
  int n = 0;
  if (!*v)
    return -1;
  for (; *v; v++) {
    if (*v < '0' || *v > '9')
      return -1;
    n = n * 10 + (*v - '0');
    if (n > 100000000)
      n = 100000000; /* too large anyway */
  }
  return n;
}

/* Read the length alone, before anything is changed: the body may not be here
   yet. Returns it, or minus the status to refuse the request with. */
static int body_length(const char *head, const char *end) {
  int length = -1;
  for (const char *p = head; p < end;) {
    const char *eol = strstr(p, "\r\n");
    char line[64];
    size_t n = (size_t)(eol - p);
    if (n >= sizeof(line))
      n = sizeof(line) - 1;
    memcpy(line, p, n);
    line[n] = '\0';
    /* A line that others may read as another header */
    size_t name = strcspn(line, ": \t");
    if (name == 0 || line[name] == ' ' || line[name] == '\t' ||
        (!line[name] && n < sizeof(line) - 1))
      return -400;
    if (header_value(line, "Transfer-Encoding"))
      return -501;
    const char *v = header_value(line, "Content-Length");
    if (v) {
      int l = parse_length(v);
      if (l < 0 || (length >= 0 && l != length))
        return -400;
      length = l;
    }
    p = eol + 2;
  }
  return length > FORGO_HTTP_MAX_BODY ? -413 : length < 0 ? 0 : length;
}

int forgo_http_parse_request(char *buf, size_t len, ForgoHttpRequest *req) {
  buf[len] = '\0';
  char *end = strstr(buf, "\r\n\r\n");
  size_t head = end ? (size_t)(end - buf) : len;
  if (strlen(buf) < head)
    return 400; /* a NUL in the headers */
  if (head > FORGO_HTTP_MAX_HEAD)
    return 431;
  if (!end)
    return 0;

  char *line = strstr(buf, "\r\n") + 2;
  int length = line > end ? 0 : body_length(line, end + 2);
  if (length < 0)
    return -length;
  char *body = end + 4;
  if (len - (size_t)(body - buf) < (size_t)length)
    return 0;
  body[length] = '\0';
  end[2] = '\0';

  /* METHOD SP TARGET SP HTTP/1.x */
  line[-2] = '\0';
  char *target = strchr(buf, ' ');
  char *version = target ? strchr(target + 1, ' ') : NULL;
  if (!version || target == buf || target[1] != '/' ||
      strncmp(version + 1, "HTTP/1.", 7) != 0)
    return 400;
  *target++ = '\0';
  *version = '\0';

  memset(req, 0, sizeof(*req));
  req->method = buf;
  req->path = target;
  req->query = "";
  char *q = strchr(target, '?');
  if (q) {
    *q = '\0';
    req->query = q + 1;
  }
  req->body = body;
  req->content_length = length;

  struct {
    const char *name;
    const char **out;
  } headers[] = {{"Authorization", &req->authorization},
                 {"Cookie", &req->cookie},
                 {"User-Agent", &req->user_agent},
                 {"Host", &req->host},
                 {"Origin", &req->origin},
                 {"Sec-Fetch-Site", &req->fetch_site},
                 {"If-None-Match", &req->if_none_match},
                 {"X-Forwarded-For", &req->forwarded_for}};
  while (line < end) {
    char *eol = strstr(line, "\r\n");
    *eol = '\0';
    for (size_t i = 0; i < sizeof(headers) / sizeof(headers[0]); i++) {
      char *v = header_value(line, headers[i].name);
      if (!v)
        continue;
      /* Two of one name: which counts would depend on who reads them. A proxy
         may repeat only X-Forwarded-For, and then the last is its own. */
      if (*headers[i].out && headers[i].out != &req->forwarded_for)
        return 400;
      *headers[i].out = v;
    }
    line = eol + 2;
  }
  return 1;
}

/* ========================================================================= */
/*  Connections                                                              */
/* ========================================================================= */

typedef enum {
  READING, /* the request isn't all here */
  SENDING, /* the response isn't all out */
  STREAM,  /* an event stream */
  FINISH,  /* all sent: wait for the client to close */
} State;

typedef struct {
  int fd;
  State state;
  time_t deadline;
  char peer[INET6_ADDRSTRLEN];
  char *in;
  size_t in_len, in_cap;
  char *out;
  size_t out_len, out_cap, out_sent;
  int failed; /* out of memory: the response isn't whole */
} Conn;

struct ForgoHttpServer {
  int listen_fd; /* -1 once stopped */
  ForgoHttpServerOptions opt;
  Conn *conns; /* the first count are in use, oldest first */
  int count;
  struct pollfd *fds;
};

static time_t now_sec(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec;
}

static int set_nonblocking(int fd) {
  int flags = fcntl(fd, F_GETFL);
  return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

ForgoHttpServer *forgo_http_server_create(int listen_fd,
                                          const ForgoHttpServerOptions *opt) {
  ForgoHttpServer *s = calloc(1, sizeof(*s));
  if (!s)
    return NULL;
  s->listen_fd = listen_fd;
  s->opt = *opt;
  s->conns = calloc((size_t)opt->max_connections, sizeof(*s->conns));
  s->fds = calloc((size_t)opt->max_connections + 1, sizeof(*s->fds));
  /* Another process may take the connection between poll and accept */
  if (!s->conns || !s->fds || set_nonblocking(listen_fd) != 0) {
    forgo_http_server_destroy(s);
    return NULL;
  }
  return s;
}

static void conn_remove(ForgoHttpServer *s, int i) {
  Conn *c = &s->conns[i];
  close(c->fd);
  free(c->in);
  free(c->out);
  memmove(c, c + 1, (size_t)(s->count - i - 1) * sizeof(*c));
  s->count--;
}

void forgo_http_server_destroy(ForgoHttpServer *s) {
  if (!s)
    return;
  while (s->count > 0)
    conn_remove(s, s->count - 1);
  free(s->conns);
  free(s->fds);
  free(s);
}

static void conn_append(void *to, const void *data, size_t len) {
  Conn *c = to;
  if (c->out_cap - c->out_len < len && c->out_sent > 0) {
    c->out_len -= c->out_sent;
    memmove(c->out, c->out + c->out_sent, c->out_len);
    c->out_sent = 0;
  }
  if (c->out_cap - c->out_len < len) {
    size_t cap = c->out_cap ? c->out_cap : 4096;
    while (cap - c->out_len < len)
      cap *= 2;
    char *p = realloc(c->out, cap);
    if (!p) {
      c->failed = 1;
      return;
    }
    c->out = p;
    c->out_cap = cap;
  }
  memcpy(c->out + c->out_len, data, len);
  c->out_len += len;
}

/* Send what the client takes now. Returns -1 if it is gone. */
static int conn_flush(Conn *c) {
  while (c->out_sent < c->out_len) {
    ssize_t n = write(c->fd, c->out + c->out_sent, c->out_len - c->out_sent);
    if (n < 0 && errno == EINTR)
      continue;
    if (n < 0)
      return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
    c->out_sent += (size_t)n;
  }
  if (c->state == SENDING) {
    /* To close with something unread could take the response back */
    shutdown(c->fd, SHUT_WR);
    c->state = FINISH;
    c->deadline = now_sec() + FINISH_SEC;
  }
  return 0;
}

static void conn_refuse(Conn *c, int status) {
  ForgoHttpCtx ctx = {.fd = c->fd, .write = conn_append, .write_to = c};
  forgo_http_error(&ctx, status, "invalid_request");
}

static void conn_answer(ForgoHttpServer *s, int i,
                        const ForgoHttpRequest *req) {
  Conn *c = &s->conns[i];
  ForgoHttpCtx ctx = {
      .fd = c->fd,
      .write = conn_append,
      .write_to = c,
      .method = req->method,
      .path = req->path,
      .query = req->query,
      .body = req->body,
      .content_length = req->content_length,
      .auth_header = req->authorization,
      .cookie_header = req->cookie,
      .client_ip = c->peer,
      .user_agent = req->user_agent ? req->user_agent : "",
      .if_none_match = req->if_none_match,
  };
  /* A stream already, for what the handler sends on it */
  c->state = STREAM;
  s->opt.handle(&ctx, req);
  /* No connection is added or removed meanwhile, so c is still it */
  if (c->state == STREAM && !ctx.keep_open)
    c->state = SENDING;
}

void forgo_http_server_unanswer(ForgoHttpCtx *ctx) {
  Conn *c = ctx->write_to;
  c->out_len = 0;
  ctx->responded = 0;
}

/* Returns -1 if the connection is over. */
static int conn_read(ForgoHttpServer *s, int i) {
  Conn *c = &s->conns[i];
  if (c->state != READING) {
    /* Whatever still comes is of no interest, only the end */
    char buf[4096];
    ssize_t n = read(c->fd, buf, sizeof(buf));
    return n > 0 || (n < 0 && (errno == EAGAIN || errno == EINTR)) ? 0 : -1;
  }

  if (c->in_cap - c->in_len < 2) {
    size_t cap = c->in_cap ? c->in_cap * 2 : 2048;
    char *p = realloc(c->in, cap);
    if (!p)
      return -1;
    c->in = p;
    c->in_cap = cap;
  }
  ssize_t n = read(c->fd, c->in + c->in_len, c->in_cap - c->in_len - 1);
  if (n < 0)
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? 0 : -1;
  if (n == 0)
    return -1;
  c->in_len += (size_t)n;

  ForgoHttpRequest req = {0};
  int status = forgo_http_parse_request(c->in, c->in_len, &req);
  if (status == 0)
    return 0;
  if (status == 1) {
    conn_answer(s, i, &req);
  } else {
    conn_refuse(c, status);
    c->state = SENDING;
  }
  free(c->in);
  c->in = NULL;
  c->in_len = c->in_cap = 0;
  if (c->failed)
    return -1;
  c->deadline = now_sec() + FORGO_HTTP_SEND_SEC;
  return conn_flush(c);
}

/* A connection is over that the caller didn't close. */
static void conn_lost(ForgoHttpServer *s, int i) {
  int fd = s->conns[i].fd;
  int stream = s->conns[i].state == STREAM;
  conn_remove(s, i);
  if (stream && s->opt.stream_closed)
    s->opt.stream_closed(fd);
}

/* Make room: the oldest connection goes, of those that have their response,
   or else of those that still haven't sent a request, or taken a response. */
static int evict(ForgoHttpServer *s) {
  static const State order[] = {FINISH, READING, SENDING};
  for (size_t k = 0; k < sizeof(order) / sizeof(order[0]); k++)
    for (int i = 0; i < s->count; i++)
      if (s->conns[i].state == order[k]) {
        conn_remove(s, i);
        return 0;
      }
  return -1;
}

static void accept_some(ForgoHttpServer *s) {
  /* Not all: other processes may be free, and others here are waiting */
  for (int k = 0; k < 16; k++) {
    if (s->count == s->opt.max_connections && evict(s) != 0)
      return;
    struct sockaddr_storage addr = {0};
    socklen_t len = sizeof(addr);
    int fd = accept(s->listen_fd, (struct sockaddr *)&addr, &len);
    if (fd < 0) {
      if ((errno == EMFILE || errno == ENFILE) && evict(s) == 0)
        continue;
      if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR &&
          errno != ECONNABORTED)
        perror("accept");
      return;
    }
    if (set_nonblocking(fd) != 0) {
      close(fd);
      continue;
    }
    Conn *c = &s->conns[s->count++];
    memset(c, 0, sizeof(*c));
    c->fd = fd;
    c->deadline = now_sec() + FORGO_HTTP_READ_SEC;
    const void *ip =
        addr.ss_family == AF_INET6
            ? (const void *)&((struct sockaddr_in6 *)&addr)->sin6_addr
            : (const void *)&((struct sockaddr_in *)&addr)->sin_addr;
    if (!inet_ntop(addr.ss_family, ip, c->peer, sizeof(c->peer)))
      c->peer[0] = '\0';
  }
}

void forgo_http_server_poll(ForgoHttpServer *s, int timeout_ms) {
  int n = s->count;
  for (int i = 0; i < n; i++) {
    const Conn *c = &s->conns[i];
    short events = c->state == SENDING ? POLLOUT : POLLIN;
    if (c->out_sent < c->out_len)
      events |= POLLOUT;
    s->fds[i] = (struct pollfd){.fd = c->fd, .events = events};
    if (c->state != STREAM && (timeout_ms < 0 || timeout_ms > 1000))
      timeout_ms = 1000; /* it has a deadline */
  }
  s->fds[n] = (struct pollfd){.fd = s->listen_fd, .events = POLLIN};

  if (poll(s->fds, (nfds_t)n + 1, timeout_ms) < 0) {
    if (errno != EINTR)
      perror("poll");
    return;
  }

  /* From the last, as a connection that is over moves the later ones. A
     handler can close streams but not remove them: that waits until here. */
  time_t now = now_sec();
  for (int i = n - 1; i >= 0; i--) {
    Conn *c = &s->conns[i];
    short ev = s->fds[i].revents;
    int over = c->state != STREAM && now >= c->deadline;
    if (!over && (ev & POLLOUT))
      over = conn_flush(c) != 0;
    if (!over && (ev & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
      if (c->state == SENDING)
        over = (ev & (POLLHUP | POLLERR | POLLNVAL)) != 0;
      else
        over = conn_read(s, i) != 0;
    }
    if (over)
      conn_lost(s, i);
  }
  if (s->listen_fd >= 0 && (s->fds[n].revents & POLLIN))
    accept_some(s);
}

void forgo_http_server_stop(ForgoHttpServer *s) {
  s->listen_fd = -1;
}

int forgo_http_server_pending(const ForgoHttpServer *s) {
  int n = 0;
  for (int i = 0; i < s->count; i++)
    n += s->conns[i].state == SENDING;
  return n;
}

static Conn *find_stream(ForgoHttpServer *s, int fd) {
  for (int i = 0; i < s->count; i++)
    if (s->conns[i].fd == fd && s->conns[i].state == STREAM)
      return &s->conns[i];
  return NULL;
}

int forgo_http_server_send(ForgoHttpServer *s, int fd, const void *data,
                           size_t len) {
  Conn *c = find_stream(s, fd);
  if (!c)
    return -1;
  if (c->out_len - c->out_sent > FORGO_HTTP_MAX_BEHIND) {
    c->failed = 1;
  } else {
    conn_append(c, data, len);
  }
  if (c->failed) {
    /* Nothing more can be made of what it has */
    c->out_sent = c->out_len;
    c->state = SENDING;
    c->deadline = 0;
    return -1;
  }
  return 0;
}

void forgo_http_server_close(ForgoHttpServer *s, int fd) {
  Conn *c = find_stream(s, fd);
  if (!c)
    return;
  c->state = SENDING;
  c->deadline = now_sec() + FINISH_SEC;
}
