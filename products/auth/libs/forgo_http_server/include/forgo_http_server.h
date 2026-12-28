/*
    forgo_http_server.h
    -------------------
    Connections for forgo_http, many at a time in one thread.

    A request is given to the handler once all of it is here, and what the
    handler writes is sent as fast as the client takes it. So a client that is
    slow, or sends nothing, keeps nobody else waiting.
*/

#ifndef FORGO_HTTP_SERVER_H
#define FORGO_HTTP_SERVER_H

#include "forgo_http.h"

#include <stddef.h>

#define FORGO_HTTP_MAX_HEAD 16384 /* request line and headers */
#define FORGO_HTTP_MAX_BODY 8191

/* Seconds for a whole request to arrive, and for a response to be taken */
#define FORGO_HTTP_READ_SEC 10
#define FORGO_HTTP_SEND_SEC 30

/* What a client of an event stream may be behind before it is dropped */
#define FORGO_HTTP_MAX_BEHIND (1024 * 1024)

/* -- Requests -------------------------------------------------------------- */

/* Pointers into the buffer it was parsed from. A header that isn't there is
   NULL. */
typedef struct {
  const char *method;
  const char *path;
  const char *query; /* "" if none */
  const char *body;  /* "" if none */
  int content_length;
  const char *authorization;
  const char *cookie;
  const char *user_agent;
  const char *forwarded_for; /* X-Forwarded-For */
  const char *host;
  const char *origin;
  const char *fetch_site; /* Sec-Fetch-Site */
  const char *if_none_match;
} ForgoHttpRequest;

/* Parse the request in buf[0..len), which needs room for one more byte.
   Returns 0 if more is needed, 1 if req is filled in (and buf changed), or the
   HTTP status (400 or more) to refuse it with. */
int forgo_http_parse_request(char *buf, size_t len, ForgoHttpRequest *req);

/* -- Server ---------------------------------------------------------------- */

typedef struct ForgoHttpServer ForgoHttpServer;

typedef struct {
  /* Answer a request, with the helpers of forgo_http.h. ctx has the request's
     parts and the peer's address, for the handler to add to. Its keep_open
     after the call makes the connection an event stream. */
  void (*handle)(ForgoHttpCtx *ctx, const ForgoHttpRequest *req);
  /* An event stream's client is gone. Not called after close(). */
  void (*stream_closed)(int fd);
  int max_connections;
} ForgoHttpServerOptions;

/* listen_fd stays the caller's. NULL if out of memory. */
ForgoHttpServer *forgo_http_server_create(int listen_fd,
                                          const ForgoHttpServerOptions *opt);
void forgo_http_server_destroy(ForgoHttpServer *s);

/* Wait for something to happen, at most timeout_ms, and deal with it. Returns
   after a signal, too. */
void forgo_http_server_poll(ForgoHttpServer *s, int timeout_ms);

/* Take no more connections. */
void forgo_http_server_stop(ForgoHttpServer *s);

/* Forget what a handler has answered so far, so that it can answer something
   else. Not on an event stream. */
void forgo_http_server_unanswer(ForgoHttpCtx *ctx);

/* How many responses aren't sent yet. */
int forgo_http_server_pending(const ForgoHttpServer *s);

/* Send more on an event stream. -1 if there is none, or its client is too far
   behind: then it is closed, and it's for the caller to forget it. */
int forgo_http_server_send(ForgoHttpServer *s, int fd, const void *data,
                           size_t len);

/* Close an event stream once what was sent is out. */
void forgo_http_server_close(ForgoHttpServer *s, int fd);

#endif /* FORGO_HTTP_SERVER_H */
