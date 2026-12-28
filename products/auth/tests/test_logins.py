#!/usr/bin/env python3
"""Logins and what they may do: who is locked out by whose guesses, what ends
with "revoke all", and what an answer says when only the log couldn't be saved.

See authserver.py for STORE.
"""

import base64
import hashlib
import http.client
import json
import re
import sqlite3
import time
import urllib.parse
from contextlib import contextmanager

from authserver import (CALLBACK, PORT, STORE, WORKERS, api, at_once, check, enroll, finish,
                        fresh_step, join, request, run, totp)

VERIFIER = "v" * 50
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().strip("=")
DEVICE = "urn:ietf:params:oauth:grant-type:device_code"


def send(method, path, form=None, headers=None):
    """Like request(), with all headers of the answer: cookies matter here."""
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
    headers = dict(headers or {})
    body = None
    if form is not None:
        body = urllib.parse.urlencode(form)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    c.request(method, path, body, headers)
    r = c.getresponse()
    text = r.read().decode()
    cookies = dict(v.split(";")[0].split("=", 1) for k, v in r.getheaders() if k == "Set-Cookie")
    c.close()
    return r.status, text, cookies, r


def login(name, code, ip="203.0.113.1", browser=None, **more):
    headers = {"X-Forwarded-For": ip}
    if browser:
        headers["Cookie"] = f"forgo_browser={browser}"
    return send("POST", "/login", {"username": name, "totp_code": code, **more}, headers)


def user(name):
    users = api("GET", "/api/v1/users?limit=100")["users"]
    return next(u for u in users if u["username"] == name)


def step_after(step):
    """A code for a later step than this one, that is good now"""
    while int(time.time()) // 30 + 1 <= step:
        time.sleep(0.5)
    return step + 1


def test_lockout(_):
    secret, codes = enroll(join("ann"))
    step = fresh_step()
    _, _, cookies, _ = login("ann", totp(secret, step))
    browser = cookies.get("forgo_browser")
    check("A login makes the browser known", cookies.get("forgo_sid") and
          re.fullmatch(r"[\w-]{22}\.[\w-]{43}", browser or ""), cookies)

    bad = "000000" if totp(secret, step + 1) != "000000" else "000001"
    at_once(lambda _: login("ann", bad), range(6))
    good = totp(secret, step + 1)
    _, page, cookies, _ = login("ann", good)
    check("Five wrong codes lock out who sent them", not cookies and "Too many" in page, page[-300:])
    at_once(lambda i: login("ann", bad, f"198.51.100.{i}"), range(20))
    _, page, cookies, _ = login("ann", good, "192.0.2.9")
    check("Twenty, wherever from, lock out all strangers", not cookies and "Too many" in page)
    join("eve")
    other = login("eve", bad, browser=browser)[1]
    check("The cookie of one user is no use for another",
          not login("ann", good, browser="x" + browser)[2], other[-200:])
    _, page, cookies, _ = login("ann", good, browser=browser)
    check("... but the user gets in with a browser that is known",
          cookies.get("forgo_sid") and cookies.get("forgo_browser") == browser, (cookies, re.findall(r"<forgo-alert[^<]*<", page)))
    _, _, cookies, _ = login("eve", "", browser=browser)
    eve, _ = enroll(join("eva"))
    both = login("eva", totp(eve, fresh_step()), browser=browser)[2]["forgo_browser"]
    check("A browser can be known to several users",
          both.count(".") == 2 and both.split(".")[0] == browser.split(".")[0], both)
    page = login("ann", bad, browser=both)[1]
    check("... each of whom it stays known to", "Invalid" in page or "already" in page, page[-300:])
    at_once(lambda _: login("ann", bad, browser=browser), range(5))
    page = login("ann", bad, browser=browser)[1]
    check("Guesses from a known browser are counted too", "Too many" in page)
    _, _, cookies, _ = send("POST", "/recover", {"username": "ann", "recovery_code": codes[0]})
    check("A recovery code works all the same", cookies.get("forgo_sid"))

    def recover(_):
        return send("POST", "/recover", {"username": "ann", "recovery_code": codes[1]})[2].get("forgo_sid")

    for i in range(1, 6):
        codes[1] = codes[i + 1]
        won = [s for s in at_once(recover, range(2)) if s]
        alive = [s for s in won if request("GET", "/account", cookie=s)[0] == 200]
        if len(alive) != 1:
            break
    check("Sent twice, a recovery code still gives one login that works", len(alive) == 1, (won, alive))


def test_setup(_):
    sid = join("ben")
    to = "/oauth/authorize?client_id=app&state=a%26b"
    path = "/account/totp/setup?return_to=" + urllib.parse.quote(to, safe="")
    _, page, _, _ = request("GET", path, cookie=sid)
    check("Setting up TOTP remembers where the login was going",
          'href="/oauth/authorize?client_id=app&amp;state=a%26b"' in page and
          'name="return_to" value="/oauth/authorize?client_id=app&amp;state=a%26b"' in page, page[-900:])
    for bad in ("//evil.example", "javascript:alert(1)", "https://evil.example/", "/\\evil.example"):
        _, evil, _, _ = request("GET", "/account/totp/setup?return_to=" + urllib.parse.quote(bad, safe=""), cookie=sid)
        check(f"... but not {bad}", "evil" not in evil and "javascript:" not in evil and 'href="/"' in evil)
    _, page, _, _ = request("GET", path, cookie=sid)
    secret = base64.b32decode(re.search(r"<code[^>]*>([A-Z2-7]{32})</code>", page)[1])
    step = fresh_step()
    _, page, _, _ = request("POST", "/account/totp/setup", {"totp_code": "12345", "return_to": to}, sid)
    check("After a wrong code too", path in page.replace("&amp;", "&"), page[-600:])
    code = totp(secret, step)
    _, page, _, _ = request("POST", "/account/totp/setup", {"totp_code": code, "return_to": to}, sid)
    check("... and at the end", 'href="/oauth/authorize?client_id=app&amp;state=a%26b"' in page, page[-600:])
    check("The code that set it up doesn't log in", not login("ben", code)[2])
    check("... but the next one does", login("ben", totp(secret, step + 1))[2])


def authorize(sid, client="app", **more):
    form = {"response_type": "code", "client_id": client, "redirect_uri": CALLBACK,
            "scope": "openid api:read", "state": "s 1", "code_challenge": CHALLENGE,
            "code_challenge_method": "S256", **more}
    to = request("POST", "/oauth/authorize", form, sid)[3]
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(to).query))


def token(headers=None, **form):
    status, text, _, r = send("POST", "/oauth/token", form, headers)
    return status, json.loads(text), r


def redeem(code, **more):
    return token(grant_type="authorization_code", client_id="app", code=code,
                 redirect_uri=CALLBACK, code_verifier=VERIFIER, **more)


def start_device(sid):
    d = json.loads(send("POST", "/oauth/device/code", {"client_id": "tv", "scope": "api:read api:write"})[1])
    page = request("POST", "/oauth/device", {"user_code": d["user_code"]}, sid)[1]
    form = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', page))
    return d["device_code"], {**form, "answer": "approve"}


def test_oauth(_):
    sid = join("cat")
    uid = user("cat")["user_id"]
    check("The user can say no", authorize(sid, answer="deny") ==
          {"error": "access_denied", "state": "s 1", "iss": f"http://localhost:{PORT}"})

    code = authorize(sid)["code"]
    device, form = start_device(sid)
    check("The page says what the device gets", form["scope"] == "api:read", form)
    api("POST", f"/api/v1/users/{uid}/roles", {"domain_id": "test", "role": "editor"})
    request("POST", "/oauth/device", form, sid)
    status, t, _ = token(grant_type=DEVICE, client_id="tv", device_code=device)
    check("... and a role that comes in between adds nothing", t.get("scope") == "api:read", t)
    status, t, _ = token(grant_type="refresh_token", client_id="tv", refresh_token=t["refresh_token"])
    check("... nor later", t.get("scope") == "api:read", t)

    device, form = start_device(sid)
    request("POST", "/oauth/device", form, sid)
    api("DELETE", f"/api/v1/users/{uid}/sessions")
    check("Ending all logins ends those about to begin",
          redeem(code)[1].get("error") == "invalid_grant" and
          token(grant_type=DEVICE, client_id="tv", device_code=device)[1].get("error") == "invalid_grant")


def test_http(_):
    made = api("POST", "/api/v1/clients", {"client_id": "worker", "domain_id": "test",
                                           "client_secret": "a+b%2Fc d",
                                           "confidential": True, "grant_types": ["client_credentials"],
                                           "allowed_scopes": ["api:read"]})
    secret = made.get("client_secret") or "a+b%2Fc d"

    def basic(s):
        pair = base64.b64encode(f"worker:{s}".encode()).decode()
        return token({"Authorization": f"Basic {pair}"}, grant_type="client_credentials", scope="api:read")

    status, t, _ = basic(urllib.parse.quote_plus(secret))
    check("A secret in the Authorization header is form-encoded", status == 200, t)
    status, t, r = basic("wrong")
    check("A wrong one is answered with how to do it",
          status == 401 and "Basic" in (r.getheader("WWW-Authenticate") or ""), (status, t))
    status, text, _, r = send("POST", "/oauth/userinfo", {})
    check("Userinfo takes POST, and says what is missing",
          status == 401 and "Bearer" in (r.getheader("WWW-Authenticate") or ""), (status, text))
    for path in ("/oauth/token", "/api/v1/clients", "/api/v1/users/x/roles"):
        status, _, _, r = send("OPTIONS", path, None, {"Origin": "https://x.example",
                                                      "Access-Control-Request-Method": "POST"})
        check(f"A browser may ask before it calls {path}", status == 204, status)


def test_invite(_):
    code = api("POST", "/api/v1/invites", {})["code"]
    join("dave")
    form = {"username": "dave", "display_name": "D", "email": "d@example.com"}
    request("POST", f"/invite/{code}", form)
    form["username"] = "dana"
    _, _, sid, _ = request("POST", f"/invite/{code}", form)
    check("An invite isn't spent on a name that is taken", sid)
    code = api("POST", "/api/v1/invites", {})["code"]
    won = [s for s in at_once(lambda i: request("POST", f"/invite/{code}", {
        "username": f"many{i}", "display_name": "M", "email": f"m{i}@example.com"})[2], range(8)) if s]
    check("One invite, one user", len(won) == 1, len(won))


def test_mail(server):
    sid = join("fay")
    at_once(lambda _: request("POST", "/account/email/resend", {}, sid), range(8))
    sent = server.log().count("fay@example.com")
    check("Asking for the link again and again sends one mail", sent == 1, sent)


def test_streams(_):
    sid = join("gus")
    _, text, _, _ = request("GET", "/account/domains.json", cookie=sid)
    check("The list of applications needs no stream", "domains" in json.loads(text), text)
    streams = []
    for _ in range(6 * WORKERS + 6):
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
        c.request("GET", "/account/events", headers={"Cookie": f"forgo_sid={sid}"})
        streams.append((c, c.getresponse()))
    open_ = sum(r.status == 200 for _, r in streams)
    check("One user can't take all event streams", 6 <= open_ <= 6 * WORKERS, open_)
    sid = join("hal")
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
    c.request("GET", "/account/events", headers={"Cookie": f"forgo_sid={sid}"})
    check("... and another still gets one", c.getresponse().status == 200)
    for c, _ in streams:
        c.close()


@contextmanager
def no_log():
    """The audit log can't be written, and all else can"""
    with sqlite3.connect(STORE.removeprefix("sqlite:"), timeout=20) as db:
        db.execute("ALTER TABLE audit_events RENAME TO gone")
    try:
        yield
    finally:
        with sqlite3.connect(STORE.removeprefix("sqlite:"), timeout=20) as db:
            db.execute("ALTER TABLE gone RENAME TO audit_events")


def test_saved(_):
    if not STORE.startswith("sqlite:"):
        return
    sid = join("ida")
    code = api("POST", "/api/v1/invites", {})["code"]
    login_code = authorize(sid)["code"]
    with no_log():
        status, t, _ = redeem(login_code)
        check("A token that was given is answered, though it isn't in the log", status == 200, t)
        status, t, _ = token(grant_type="refresh_token", client_id="app", refresh_token=t.get("refresh_token"))
        check("... and a refreshed one", status == 200, t)
        secret, codes = enroll(sid)
        check("... and recovery codes", len(codes) == 10)
        _, page, new, _ = request("POST", f"/invite/{code}", {
            "username": "jon", "display_name": "J", "email": "jon@example.com"})
        check("... and an account", new, page[-300:])
    status, t, _ = token(grant_type="refresh_token", client_id="app", refresh_token=t["refresh_token"])
    check("... so nothing is asked for twice", status == 200, t)


DOMAIN = {
    "domain_id": "test", "display_name": "Test", "audience_url": f"http://localhost:{PORT}",
    "default_role": "user", "scopes": {"api:read": "Read", "api:write": "Write"},
    "roles": {"user": {"scopes": ["api:read"]}, "editor": {"scopes": ["api:read", "api:write"]}}}
CLIENTS = [
    {"client_id": "app", "redirect_uri": CALLBACK, "confidential": False, "domain_id": "test",
     "allowed_scopes": ["api:read"], "grant_types": ["authorization_code"]},
    {"client_id": "tv", "confidential": False, "domain_id": "test",
     "allowed_scopes": ["api:read", "api:write"], "grant_types": ["device_code"]}]
run([test_lockout, test_setup, test_oauth, test_http, test_invite, test_mail, test_streams, test_saved],
    trusted_proxies="127.0.0.1", domains=[DOMAIN], clients=CLIENTS)
finish()
