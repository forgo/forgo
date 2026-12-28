#!/usr/bin/env python3
"""Clients that are slow, rude or guessing, against a running server.

See authserver.py for STORE.
"""

import contextlib
import hmac
import http.server
import json
import re
import socket
import struct
import threading
import time
import urllib.parse

from authserver import (PORT, TOKEN, WORKERS, api, at_once, check, connect, enroll, exchange,
                        finish, join, request, run)

mails, unsigned = [], []
SECRET = "what the webhook knows"


class Webhook(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        signature = hmac.digest(SECRET.encode(), body, "sha256").hex()
        unsigned.extend([body] * (signature != self.headers["X-Forgo-Signature"]))
        m = json.loads(body)
        if "code" in m:  # not the links to verify an address
            mails.append(m)
        try:
            self.send_response(200)
            self.end_headers()
        except OSError:
            pass  # the server doesn't wait for the answer

    def log_message(self, *_):
        pass


def mail(n):
    """The nth mail, once it is here."""
    for _ in range(50):
        if len(mails) > n:
            return mails[n]
        time.sleep(0.1)
    raise AssertionError(f"mail {n} didn't come: {mails}")


def healthy():
    start = time.monotonic()
    ok = request("GET", "/api/v1/health")[0] == 200
    return ok and time.monotonic() - start < 1


def test_slow(_):
    socks = [connect(d) for d in (b"", b"GET / HT", b"POST /login HTTP/1.1\r\n"
                                  b"Content-Length: 100\r\n\r\nusername=")
             for _ in range(40)]
    check("120 slow clients keep nobody waiting", all(healthy() for _ in range(10)))
    start = time.monotonic()
    socks[0].settimeout(20)
    ended = socks[0].recv(1) == b""
    check("A client that sends nothing is dropped",
          ended and time.monotonic() - start < 15, time.monotonic() - start)
    for s in socks:
        s.close()


def test_rude(server):
    for i in range(60):
        s = connect(b"GET /static/admin/users.js HTTP/1.1\r\n\r\n")
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        if i % 2:
            s.recv(1)
        s.close()
    check("Clients that leave early do no harm", healthy())
    check("... and no worker died", "restarting" not in server.log())


def test_framing(_):
    big = exchange(b"POST /oauth/token HTTP/1.1\r\nContent-Length: 9000\r\n\r\n" + b"a" * 9000)
    check("A body that is too large is refused, not cut", b" 413 " in big[:20], big[:80])
    both = exchange(b"POST /oauth/token HTTP/1.1\r\nContent-Length: 5\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    check("A body with two lengths is refused", b" 501 " in both[:20], both[:80])
    body = b"grant_type=client_credentials&client_id=none"
    s = connect(b"POST /oauth/token HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(body))
    for i in range(0, len(body), 9):
        s.sendall(body[i:i + 9])
        time.sleep(0.02)
    got = s.recv(4096)
    check("A body in pieces is read whole", b"invalid_client" in got, got)


def test_rate(_):
    def ask(ip):
        return request("GET", "/api/v1/health", headers={"X-Forwarded-For": ip})[0]
    # The first address is the client's own invention
    got = [ask(f"1.2.3.{i % 250}, 198.51.100.7") for i in range(100 * WORKERS + 50)]
    check("Behind a proxy a client is limited", 429 in got, set(got))
    check("... and another isn't", ask("198.51.100.8") == 200)
    check("... nor are tools on this machine", healthy())


def test_redirects(server):
    sid = join("rita")
    for to in ("/\\evil.example", "//evil.example", "/\t/evil.example", "https://evil.example"):
        _, page, _, _ = request("GET", "/login?return_to=" + urllib.parse.quote(to, safe=""))
        check(f"No login leads to {to!r}", "evil.example" not in page)
    long = "/oauth/authorize?" + urllib.parse.urlencode({
        "client_id": "app", "redirect_uri": "http://localhost:9999/callback",
        "response_type": "code", "scope": "api:read", "state": "s" * 500 + "&",
        "nonce": "n" * 250, "ui": "&" * 400, "code_challenge": "c" * 43, "code_challenge_method": "S256"})
    status, _, _, to = request("GET", long)
    back = urllib.parse.parse_qs(urllib.parse.urlparse(to).query)["return_to"][0]
    check("A long request comes back whole after login", status == 302 and back == long,
          (status, len(back), len(long)))
    return sid


def test_pages(_):
    """A page is sent whole or not at all, however long what goes into it."""
    sid = join("pia")
    enroll(sid)
    long = "/" + '"' * 2500
    for path, form in (("/login", {"username": "pia", "return_to": long}),
                       ("/login", {"username": "nobody", "return_to": long})):
        request("GET", "/account", cookie=sid)
        _, page, _, _ = request("POST", path, form)
        check(f"A page with a long value ends where it should ({form['username']})",
              page.rstrip().endswith("</html>") and page.count("<html") == 1 and
              page.count("&quot;") >= 2500, (len(page), page[-120:]))


def test_methods(_):
    sid = join("mia")
    for method in ("HEAD", "TRACE", "FOO", "post"):
        status = request(method, "/logout", cookie=sid)[0]
        check(f"{method} doesn't do what POST does", status == 405, status)
    check("... and the session is still there", request("GET", "/account", cookie=sid)[0] == 200)
    out = exchange(b"HEAD /login HTTP/1.1\r\n\r\n")
    check("HEAD gives a page's headers alone", b" 200 " in out[:20] and out.endswith(b"\r\n\r\n"), out[-80:])


def test_long_lists(server):
    """Lists that don't fit are refused: they ran over the stack."""
    names = [f"some-rather-long-scope-name-{i:04d}" for i in range(16)]
    ways = [("POST", "/api/v1/clients", {"client_id": "long", "domain_id": "test",
                                         "allowed_scopes": names}),
            ("PUT", "/api/v1/clients/app", {"allowed_scopes": names}),
            ("PUT", "/api/v1/clients/app", {"grant_types": ["x" * 250] * 4}),
            ("PUT", "/api/v1/domains/test", {"client_ids": ["c" * 250] * 20}),
            ("POST", "/api/v1/roles", {"name": "r", "domain_id": "test", "scopes": ["s" * 255] * 3})]
    for method, path, body in ways:
        status = request(method, path, body=body)[0]
        check(f"{method} {path} with a list that is too long is refused", status == 400, status)
    check("... and no worker died", healthy() and "restarting" not in server.log())


def admin_login():
    s = exchange(b"POST /admin/login HTTP/1.1\r\nContent-Length: %d\r\n\r\ntoken=%s"
                 % (len(TOKEN) + 6, TOKEN.encode())).decode()
    return re.search(r"forgo_admin=([^;]+)", s)[1]


def as_admin(cookie, path="/admin/api/v1/clients"):
    return exchange(f"GET {path} HTTP/1.1\r\nCookie: forgo_admin={cookie}\r\n\r\n".encode())


def read_until(s, word, seconds):
    end = time.monotonic() + seconds
    out = b""
    try:
        while word not in out and time.monotonic() < end:
            s.settimeout(max(end - time.monotonic(), 0.01))
            chunk = s.recv(65536)
            if not chunk:
                return out + b"<end>"
            out += chunk
    except TimeoutError:
        pass
    return out


def test_admin_logout(_):
    one, two = admin_login(), admin_login()
    check("Each admin login has a session of its own", one != two)
    check("An admin session works", b" 200 " in as_admin(one)[:20])
    events = connect(f"GET /admin/events HTTP/1.1\r\nCookie: forgo_admin={one}\r\n\r\n".encode())
    got = read_until(events, b"event: stats", 5)
    check("Events arrive", b"event: stats" in got, got[:200])
    exchange(f"POST /admin/logout HTTP/1.1\r\nCookie: forgo_admin={one}\r\n"
             f"Content-Length: 0\r\n\r\n".encode())
    got = at_once(as_admin, [one] * 12)
    check("After logout a copy of the cookie is useless, on every worker",
          all(b" 401 " in g[:20] for g in got), {g[:20] for g in got})
    check("... and its events end", read_until(events, b"<none>", 25).endswith(b"<end>"))
    check("... but another login goes on", b" 200 " in as_admin(two)[:20])
    forged = two.rsplit(".", 1)[0] + "." + "0" * 64
    check("A cookie with a made-up signature is refused", b" 401 " in as_admin(forged)[:20])


def login_code(name, code):
    return request("POST", "/login", {"username": name, "email_code": code})[2]


def wrong(code, i=1):
    letters = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    return code[:-1] + letters[(letters.index(code[-1]) + i) % 32]


def verified(name):
    """A user with a verified address, who can log in by email."""
    sid = join(name)
    users = api("GET", "/api/v1/users?limit=100")["users"]
    uid = next(u["user_id"] for u in users if u["username"] == name)
    api("PUT", f"/api/v1/users/{uid}", {"email_verified": 1})
    return sid


def test_login_codes(_):
    verified("carl")
    n = len(mails)
    at_once(lambda _: request("POST", "/login", {"username": "carl"}), range(8))
    code = mail(n)["code"]
    time.sleep(0.5)
    check("Asking for a code many times sends one mail", len(mails) == n + 1, mails[n:])
    check("Another user's code is of no use", not login_code("rita", code))
    won = [s for s in at_once(lambda _: login_code("carl", code), range(12)) if s]
    check("A code sent by email logs in once", len(won) == 1, len(won))

    verified("dora")
    n = len(mails)
    request("GET", "/login/email-code?username=dora&send=1")
    code = mail(n)["code"]
    at_once(lambda i: login_code("dora", wrong(code, i + 1)), range(12))
    check("A code by email is too long to guess", re.fullmatch("[2-9A-HJ-NP-Z]{8}", code), code)
    check("... so what others guess doesn't use it up, nor locks the user out",
          login_code("dora", code[:4].lower() + "-" + code[4:]))


def test_change_codes(_):
    sid = join("emil")
    form = {"email": "victim@example.org"}

    def start():
        _, page, _, _ = request("POST", "/account/email/change", form, sid)
        found = re.search(r'name="email_hash" value="([0-9a-f]{64})"', page)
        return found and found[1], page

    n = len(mails)
    digest, page = start()
    code = mail(n)["code"]
    check("Mail for the webhook is signed with its secret", mails and not unsigned, unsigned)
    check("The code goes to the new address", mails[n]["to"] == form["email"], mails[n])

    def confirm(c):
        return request("POST", "/account/email/confirm",
                       {**form, "email_hash": digest, "code": c}, sid)[0] == 302

    at_once(lambda i: confirm(wrong(code, i + 1)), range(20))
    digest = "0" * 64
    check("A code for one address claims no other", not confirm(code))

    form["email"] = "emil2@example.org"
    n = len(mails)
    digest, _ = start()
    check("The right code changes the address", confirm(mail(n)["code"]))


def test_log(server):
    code = api("POST", "/api/v1/invites", {})["code"]
    request("GET", f"/invite/{code}")
    request("GET", f"/login?return_to=%2Fsecret-place")
    exchange(b"GET /\x1b[2J HTTP/1.1\r\n\r\n")
    log = server.log()
    check("The log has no invite codes or queries",
          code not in log and "secret-place" not in log and "/invite/[redacted]" in log)
    check("... nor anything for the terminal to obey", "\x1b[2J" not in log)


def mail_server(got):
    """A mail server for one mail, whose lines go into the list. Returns its port."""
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        with listener, listener.accept()[0] as s, s.makefile("rb") as lines:
            s.settimeout(20)
            s.sendall(b"220 hello\r\n")
            body = False
            for line in lines:
                line = line.rstrip(b"\r\n").decode()
                got.append(line)
                if body and line != ".":
                    continue
                body = line == "DATA"
                s.sendall(b"354 go on\r\n" if body else b"250 ok\r\n")

    def until_it_leaves():
        with contextlib.suppress(ConnectionError):
            serve()

    threading.Thread(target=until_it_leaves, daemon=True).start()
    return listener.getsockname()[1]


def test_mail_arrives(server):
    api("POST", "/api/v1/users", {"username": "moe", "display_name": "Moe",
                                  "email": "moe@example.com", "email_verified": True})
    request("POST", "/login", {"username": "moe"})
    end = time.monotonic() + 15
    while "." not in MAIL and time.monotonic() < end:
        time.sleep(0.1)
    check("A login code sent by SMTP arrives", "RCPT TO:<moe@example.com>" in MAIL and
          "." in MAIL and re.search(r"\b[2-9A-Z]{8}\b", "\n".join(MAIL)), MAIL)


def test_dead_mail_server(_):
    verified("finn")
    start = time.monotonic()
    page = request("POST", "/login", {"username": "finn"})[1]
    check("A mail server that doesn't answer delays no login",
          "email_code" in page and time.monotonic() - start < 1, time.monotonic() - start)
    check("... nor anybody else", all(healthy() for _ in range(WORKERS * 3)))


hook = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Webhook)
threading.Thread(target=hook.serve_forever, daemon=True).start()
run([test_slow, test_rude, test_framing, test_pages, test_methods, test_long_lists,
     test_redirects, test_admin_logout,
     test_login_codes, test_change_codes, test_log, test_rate],
    email_webhook=f"http://127.0.0.1:{hook.server_port}/", email_webhook_secret=SECRET)

silent = socket.create_server(("127.0.0.1", 0))
MAIL = []
run([test_mail_arrives], smtp_host="127.0.0.1", smtp_port=mail_server(MAIL),
    smtp_from="auth@example.com")
run([test_dead_mail_server], smtp_host="127.0.0.1", smtp_port=silent.getsockname()[1],
    smtp_from="auth@example.com")
finish()
