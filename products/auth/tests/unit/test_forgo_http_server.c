/*
    test_forgo_http_server.c
    ------------------------
    Unit tests for forgo_http_server: request parsing, and connections that
    are slow, leave early, or are too many.
*/

#include "test_framework.h"
#include "forgo_http_server.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* ---- Parsing ---- */

static char g_buf[40000];

static int parse(const char *text, ForgoHttpRequest *req) {
    snprintf(g_buf, sizeof(g_buf), "%s", text);
    return forgo_http_parse_request(g_buf, strlen(text), req);
}

TEST(parse_whole_request) {
    ForgoHttpRequest r;
    ASSERT_EQ(parse("POST /a/b?x=1&y=2 HTTP/1.1\r\nHost: h\r\n"
                    "cookie:  a=b \r\nAuthorization: Bearer t\r\n"
                    "Content-Length: 5\r\n\r\nhello", &r), 1);
    ASSERT_STR_EQ(r.method, "POST");
    ASSERT_STR_EQ(r.path, "/a/b");
    ASSERT_STR_EQ(r.query, "x=1&y=2");
    ASSERT_STR_EQ(r.cookie, "a=b");
    ASSERT_STR_EQ(r.authorization, "Bearer t");
    ASSERT_STR_EQ(r.body, "hello");
    ASSERT_EQ(r.content_length, 5);
    ASSERT(r.user_agent == NULL);
    ASSERT_EQ(parse("GET / HTTP/1.1\r\n\r\n", &r), 1);
    ASSERT_STR_EQ(r.path, "/");
    ASSERT_STR_EQ(r.query, "");
    ASSERT_STR_EQ(r.body, "");
}

TEST(parse_needs_all_of_it) {
    const char *text = "POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc";
    ForgoHttpRequest r;
    for (size_t n = 0; n < strlen(text); n++) {
        snprintf(g_buf, sizeof(g_buf), "%s", text);
        ASSERT_EQ(forgo_http_parse_request(g_buf, n, &r), 0);
    }
    ASSERT_EQ(parse(text, &r), 1);
    ASSERT_STR_EQ(r.body, "abc");
}

TEST(parse_header_names_are_whole) {
    ForgoHttpRequest r;
    ASSERT_EQ(parse("GET / HTTP/1.1\r\nX-Authorization: Bearer evil\r\n"
                    "X: Cookie: evil\r\n\r\n", &r), 1);
    ASSERT(r.authorization == NULL);
    ASSERT(r.cookie == NULL);
}

TEST(attack_on_request_framing) {
    ForgoHttpRequest r;
    ASSERT_EQ(parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", &r), 501);
    ASSERT_EQ(parse("POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", &r), 400);
    ASSERT_EQ(parse("POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n", &r), 400);
    ASSERT_EQ(parse("POST / HTTP/1.1\r\nContent-Length: 1x\r\n\r\na", &r), 400);
    ASSERT_EQ(parse("POST / HTTP/1.1\r\nContent-Length: 99999999999999999999\r\n\r\n", &r), 413);
    ASSERT_EQ(parse("POST / HTTP/1.1\r\nContent-Length : 1\r\n\r\na", &r), 400);
    ASSERT_EQ(parse("GET / HTTP/1.1\r\n folded: x\r\n\r\n", &r), 400);
    ASSERT_EQ(parse("GET / HTTP/1.1\r\nno colon\r\n\r\n", &r), 400);
    ASSERT_EQ(parse("GET / HTTP/1.1\r\nCookie: a\r\nCookie: b\r\n\r\n", &r), 400);
    ASSERT_EQ(parse("GET /\r\n\r\n", &r), 400);
    ASSERT_EQ(parse("GET http://other/ HTTP/1.1\r\n\r\n", &r), 400);
    ASSERT_EQ(parse("\r\n\r\n", &r), 400);
    memcpy(g_buf, "GET /\0 HTTP/1.1\r\n\r\n", 20);
    ASSERT_EQ(forgo_http_parse_request(g_buf, 19, &r), 400);
}

TEST(parse_refuses_what_is_too_large) {
    ForgoHttpRequest r;
    memset(g_buf, 'a', sizeof(g_buf));
    memcpy(g_buf, "GET /", 5);
    ASSERT_EQ(forgo_http_parse_request(g_buf, FORGO_HTTP_MAX_HEAD, &r), 0);
    memset(g_buf + FORGO_HTTP_MAX_HEAD, 'a', 2);
    ASSERT_EQ(forgo_http_parse_request(g_buf, FORGO_HTTP_MAX_HEAD + 1, &r), 431);
    ASSERT_EQ(parse("POST / HTTP/1.1\r\nContent-Length: 8192\r\n\r\n", &r), 413);
    ASSERT_EQ(parse("POST / HTTP/1.1\r\nContent-Length: 8191\r\n\r\n", &r), 0);
}

/* ---- Connections ---- */

static int g_closed;
static int g_stream;
static char g_big[3 * 1024 * 1024];

static void handle(ForgoHttpCtx *ctx, const ForgoHttpRequest *req) {
    (void)req;
    if (strcmp(ctx->path, "/stream") == 0) {
        forgo_http_sse_begin(ctx);
        g_stream = ctx->fd;
    } else if (strcmp(ctx->path, "/big") == 0) {
        forgo_http_respond_raw(ctx, 200, "text/plain", g_big, sizeof(g_big));
    } else {
        forgo_http_json(ctx, 200, "{}");
    }
}

static void stream_closed(int fd) { g_closed = fd; }

static ForgoHttpServer *g_server;
static int g_listen;
static struct sockaddr_in g_addr;

static void start(int max) {
    signal(SIGPIPE, SIG_IGN);
    g_listen = socket(AF_INET, SOCK_STREAM, 0);
    g_addr = (struct sockaddr_in){.sin_family = AF_INET};
    g_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(g_addr);
    ASSERT_EQ(bind(g_listen, (struct sockaddr *)&g_addr, len), 0);
    ASSERT_EQ(listen(g_listen, 64), 0);
    getsockname(g_listen, (struct sockaddr *)&g_addr, &len);
    ForgoHttpServerOptions opt = {handle, stream_closed, max};
    g_server = forgo_http_server_create(g_listen, &opt);
    ASSERT(g_server != NULL);
    g_closed = -1;
}

static void stop(void) {
    forgo_http_server_destroy(g_server);
    close(g_listen);
}

static int client(const char *text) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(fd, (struct sockaddr *)&g_addr, sizeof(g_addr)) != 0)
        return -1;
    fcntl(fd, F_SETFL, O_NONBLOCK);
    if (write(fd, text, strlen(text)) != (ssize_t)strlen(text))
        return -1;
    return fd;
}

static void turn(int times) {
    for (int i = 0; i < times; i++)
        forgo_http_server_poll(g_server, 5);
}

/* What the client gets, while the server runs. Returns its length. */
static size_t take(int fd, char *out, size_t cap) {
    static char sink[65536];
    size_t total = 0;
    for (int idle = 0; idle < 20;) {
        forgo_http_server_poll(g_server, 2);
        ssize_t n = read(fd, sink, sizeof(sink));
        if (n == 0)
            break;
        if (n < 0) {
            idle++;
            continue;
        }
        idle = 0;
        for (ssize_t i = 0; i < n; i++, total++)
            if (total < cap - 1)
                out[total] = sink[i];
    }
    out[total < cap - 1 ? total : cap - 1] = '\0';
    return total;
}

TEST(attack_slow_clients_keep_nobody_waiting) {
    start(64);
    int slow[20];
    for (int i = 0; i < 20; i++)
        slow[i] = client(i % 2 ? "GET / HT" : "");
    turn(3);
    int fd = client("GET / HTTP/1.1\r\n\r\n");
    char out[512];
    take(fd, out, sizeof(out));
    ASSERT(strstr(out, "200 OK") != NULL);
    /* and one that got going later is answered, too */
    ASSERT_EQ(write(slow[1], "TP/1.1\r\n\r\n", 10), 10);
    take(slow[1], out, sizeof(out));
    ASSERT(strstr(out, "200 OK") != NULL);
    for (int i = 0; i < 20; i++)
        close(slow[i]);
    close(fd);
    stop();
}

TEST(attack_too_many_connections) {
    start(8);
    int idle[40];
    for (int i = 0; i < 40; i++) {
        idle[i] = client("");
        turn(1);
    }
    int fd = client("GET / HTTP/1.1\r\n\r\n");
    char out[512];
    take(fd, out, sizeof(out));
    ASSERT(strstr(out, "200 OK") != NULL);
    for (int i = 0; i < 40; i++)
        close(idle[i]);
    close(fd);
    stop();
}

TEST(attack_client_leaves_before_the_response) {
    start(16);
    for (int i = 0; i < 10; i++) {
        int fd = client("GET /big HTTP/1.1\r\n\r\n");
        struct linger now = {1, 0};
        setsockopt(fd, SOL_SOCKET, SO_LINGER, &now, sizeof(now));
        if (i % 2)
            turn(2);
        close(fd);
        turn(3);
    }
    int fd = client("GET / HTTP/1.1\r\n\r\n");
    char out[512];
    take(fd, out, sizeof(out));
    ASSERT(strstr(out, "200 OK") != NULL);
    close(fd);
    stop();
}

TEST(large_response_is_whole) {
    start(4);
    memset(g_big, 'x', sizeof(g_big));
    int fd = client("GET /big HTTP/1.1\r\n\r\n");
    char out[512];
    size_t n = take(fd, out, sizeof(out));
    ASSERT_EQ(n, sizeof(g_big) + (size_t)(strstr(out, "\r\n\r\n") + 4 - out));
    turn(3);
    ASSERT_EQ(forgo_http_server_pending(g_server), 0);
    close(fd);
    stop();
}

TEST(refused_request_gets_its_answer) {
    start(4);
    memset(g_big, 'a', 20000);
    g_big[20000] = '\0';
    memcpy(g_big, "GET /", 5);
    int fd = client(g_big);
    char out[512];
    take(fd, out, sizeof(out));
    ASSERT(strstr(out, "HTTP/1.1 431") != NULL);
    close(fd);
    stop();
}

TEST(stream_gets_events_until_it_is_closed) {
    start(4);
    int fd = client("GET /stream HTTP/1.1\r\n\r\n");
    turn(3);
    ASSERT_EQ(forgo_http_server_send(g_server, g_stream, "data: 1\n\n", 9), 0);
    char out[512];
    take(fd, out, sizeof(out));
    ASSERT(strstr(out, "text/event-stream") != NULL);
    ASSERT(strstr(out, "data: 1\n\n") != NULL);
    forgo_http_server_send(g_server, g_stream, "data: 2\n\n", 9);
    forgo_http_server_close(g_server, g_stream);
    ASSERT_EQ(forgo_http_server_send(g_server, g_stream, "data: 3\n\n", 9), -1);
    take(fd, out, sizeof(out));
    ASSERT(strstr(out, "data: 2\n\n") != NULL);
    ASSERT(strstr(out, "data: 3") == NULL);
    ASSERT_EQ(g_closed, -1); /* it was closed from here */
    close(fd);

    fd = client("GET /stream HTTP/1.1\r\n\r\n");
    turn(3);
    close(fd);
    turn(3);
    ASSERT_EQ(g_closed, g_stream);
    stop();
}

TEST(attack_stream_that_is_never_read) {
    start(4);
    int fd = client("GET /stream HTTP/1.1\r\n\r\n");
    turn(3);
    static char event[65536];
    memset(event, 'e', sizeof(event));
    int sent = 0;
    while (sent < 1000 &&
           forgo_http_server_send(g_server, g_stream, event, sizeof(event)) == 0) {
        sent++;
        turn(1);
    }
    ASSERT(sent > 10 && sent < 1000);
    turn(2);
    ASSERT_EQ(forgo_http_server_pending(g_server), 0);
    close(fd);
    stop();
}

int main(void) {
    printf("\n=== forgo_http_server tests ===\n\n");
    RUN(parse_whole_request);
    RUN(parse_needs_all_of_it);
    RUN(parse_header_names_are_whole);
    RUN(attack_on_request_framing);
    RUN(parse_refuses_what_is_too_large);
    RUN(attack_slow_clients_keep_nobody_waiting);
    RUN(attack_too_many_connections);
    RUN(attack_client_leaves_before_the_response);
    RUN(large_response_is_whole);
    RUN(refused_request_gets_its_answer);
    RUN(stream_gets_events_until_it_is_closed);
    RUN(attack_stream_that_is_never_read);

    return test_summary();
}
