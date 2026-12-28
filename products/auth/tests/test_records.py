#!/usr/bin/env python3
"""Clients, domains and roles: who changes them, and what they allow.

The store is what counts, the configuration file only sets it up, and users get
what their roles give. See authserver.py for STORE.
"""

import http.client
import json
import os
import pathlib
import re
import signal
import sqlite3
import subprocess
import tempfile
import time
import urllib.parse

import authserver
from authserver import (CALLBACK, PORT, STORE, Server, api, at_once, check, enroll, exchange, finish,
                        join, request)
from test_single_use import MANY, login, oauth_login, refresh, token

EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
HERE = f"http://localhost:{PORT}"


def clients():
    return {c["client_id"] for c in api("GET", "/api/v1/clients?limit=200")["clients"]}


def secret_works(client, secret):
    status, _ = token({"grant_type": "client_credentials", "client_id": client,
                       "client_secret": secret})
    return status == 200


def edit(server, change):
    """Change the configuration file, as an operator does."""
    config = json.loads(server.config.read_text())
    change(config)
    server.config.chmod(0o600)
    server.config.write_text(json.dumps(config))


def test_file(server):
    before = server.config.read_bytes()
    server.config.chmod(0o400)  # as a mounted secret

    def add(i):
        return request("POST", "/api/v1/clients",
                       body={"client_id": f"c{i}", "domain_id": "test",
                             "client_secret": f"secret-{i}", "grant_types": ["client_credentials"]})[0]

    got = at_once(add, range(MANY))
    check("Clients added at once are all there", set(got) == {201} and
          {f"c{i}" for i in range(MANY)} <= clients(), (got, clients()))
    got = at_once(lambda i: request("POST", "/api/v1/roles", body={
        "name": f"r{i}", "domain_id": "test", "scopes": ["api:read"]})[0], range(8))
    roles = api("GET", "/api/v1/roles?domain_id=test")["roles"]
    check("... and so are roles added to one domain", set(got) == {201} and
          {f"r{i}" for i in range(8)} <= set(roles), (got, list(roles)))
    got = at_once(lambda i: request("POST", "/api/v1/clients", body={
        "client_id": "same", "domain_id": "test"})[0], range(MANY))
    check("Of clients with one id, one is added", sorted(got) == [201] + [409] * (MANY - 1), got)
    api("PUT", "/api/v1/clients/tv", {"description": "changed"})
    api("DELETE", "/api/v1/clients/c0")
    check("The server doesn't write its configuration file", server.config.read_bytes() == before)

    r = api("POST", "/api/v1/config/reload")
    time.sleep(1)
    check("A reload leaves what the admin changed", r["saved"] == r["removed"] == 0 and
          "c0" not in clients() and "c1" in clients() and
          api("GET", "/api/v1/clients/tv")["description"] == "changed", r)

    def once_more(config):
        config["clients"].append({"client_id": "svc", "client_secret": "first", "domain_id": "test",
                                  "grant_types": ["client_credentials"]})
    edit(server, once_more)
    server.process.send_signal(signal.SIGHUP)
    time.sleep(1)
    check("A client added to the file works after a reload",
          all(at_once(lambda s: secret_works("svc", s), ["first"] * MANY)))

    def half(config):
        pass
    edit(server, half)
    whole = server.config.read_text()
    server.config.write_text(whole[:len(whole) // 2])
    status = request("POST", "/api/v1/config/reload")[0]
    check("Half a file changes nothing", status >= 400 and "svc" in clients(), status)
    server.config.write_text(whole)

    if not STORE:
        return
    edit(server, lambda c: c["clients"][-1].update(client_secret="second"))
    server.stop()
    server.start()
    check("After a restart, the secret in the file counts, not the one before",
          secret_works("svc", "second") and not secret_works("svc", "first"))
    check("... and what the admin did still does", secret_works("c1", "secret-1") and
          "c0" not in clients())
    edit(server, lambda c: c["clients"].pop())
    server.stop()
    server.start()
    check("A client that is gone from the file is gone",
          not secret_works("svc", "second") and "c1" in clients())
    edit(server, lambda c: c["clients"].append({"client_id": "x", "domain_id": "nowhere"}))
    server.stop()
    said = server.refuses()
    check("With a mistake in the file the server doesn't start", said and "nowhere" in said, said)
    edit(server, lambda c: c["clients"].pop())
    server.start()


def test_reload(server):
    """A reload checks what a start checks, and what it takes counts."""
    whole = server.config.read_text()

    def reload():
        s = request("POST", "/api/v1/config/reload")[0]
        time.sleep(1)
        return s

    for change in (dict(trusted_proxies="garbage"), dict(email_webhook="https://x", email_webhook_secret="s" * 20),
                   dict(acess_token_ttl=5), dict(access_token_ttl="5"), dict(registration_enabled="no")):
        edit(server, lambda c: c.update(change))
        status = reload()
        check(f"A reload with a mistake is refused ({change})", status == 400, status)
        server.config.write_text(whole)

    def lifetimes():
        r = at_once(lambda _: token({"grant_type": "client_credentials", "client_id": "c1",
                                     "client_secret": "secret-1"})[1]["expires_in"], range(MANY))
        return set(r)
    edit(server, lambda c: c.update(access_token_ttl=120))
    check("Other lifetimes count after a reload, for every worker",
          reload() == 200 and lifetimes() == {120}, lifetimes())
    server.config.write_text(whole)
    check("... and back", reload() == 200 and lifetimes() == {3600}, lifetimes())


def test_types(server):
    """Something else than was asked for isn't taken for 0."""
    join("tina")
    user = next(u["user_id"] for u in api("GET", "/api/v1/users?q=tina")["users"])
    path = f"/api/v1/users/{user}"
    before = api("GET", path)
    got = [request("PUT", path, body=b)[0] for b in (
        {"status": "disabled"}, {"status": True}, {"status": 9}, {"status": -1}, {"status": 1.5},
        {"email_verified": "yes"}, {"email_verified": 2})]
    check("A status that is no number is refused", set(got) == {400} and api("GET", path) == before, got)
    api("PUT", path, {"email_verified": True})
    check("true is true", api("GET", path)["email_verified"] is True)
    api("PUT", path, {"email_verified": 0})
    check("... and 0 is false", api("GET", path)["email_verified"] is False)


def test_pages(server):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    c.request("GET", "/static/shell.js")
    r = c.getresponse()
    tag, body = r.getheader("ETag"), r.read()
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    c.request("GET", "/static/shell.js", headers={"If-None-Match": tag})
    r = c.getresponse()
    check("Browsers keep scripts", tag and body and r.status == 304 and not r.read() and
          "no-store" not in r.getheader("Cache-Control"), (tag, r.status))
    asked = set(re.findall(r'(?:src|href)="(/static/[^"]+)"', request("GET", "/login")[1]))
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    kept = []
    for path in sorted(asked):
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
        c.request("GET", path)
        r = c.getresponse()
        kept.append(r.status == 200 and "immutable" in r.getheader("Cache-Control"))
    check("... and don't ask again for those of a page", len(kept) > 5 and all(kept), kept)
    old = min(asked).replace("/~", "/~0")
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    c.request("GET", old)
    r = c.getresponse()
    check("... but do for another version's", r.status == 200 and
          "immutable" not in r.getheader("Cache-Control"), (old, r.status))
    proxied = {"X-Forwarded-For": "203.0.113.7"}
    got = {request("GET", "/static/shell.js", headers=proxied)[0] for _ in range(150)}
    check("... which don't count as requests", got == {200} and
          request("GET", "/login", headers=proxied)[0] == 200, got)
    evil = 'usr_" data-action=del-domain'
    login(evil)
    logged = json.dumps(api("GET", "/api/v1/logs?limit=100&dir=desc"))
    check("What is no username isn't logged as one", "del-domain" not in logged and
          "(not a username)" in logged)
    page = request("GET", "/account", cookie=join("ada2"))[1]
    check("The account page has its fields", page.count("<forgo-input") == 3, page.count("<forgo-input"))


def test_consent(server):
    """What an application may do is in the admin's words, which stay text."""
    api("POST", "/api/v1/domains", {"domain_id": "cafe", "display_name": "Tea & Co", "audience_url": "https://cafe.example"})
    for name, words in (("menu", "See the menu & prices"), ("bare", "")):
        api("POST", "/api/v1/scopes", {"name": name, "description": words, "domain_id": "cafe"})
    api("POST", "/api/v1/roles", {"name": "guest", "scopes": ["menu", "bare"], "domain_id": "cafe"})
    api("PUT", "/api/v1/domains/cafe", {"default_role": "guest", "discoverable": True})
    api("POST", "/api/v1/clients", {"client_id": "cafe-web", "domain_id": "cafe", "redirect_uri": CALLBACK,
                                    "allowed_scopes": ["openid", "menu", "bare"]})
    to = "/oauth/authorize?" + urllib.parse.urlencode({
        "client_id": "cafe-web", "redirect_uri": CALLBACK, "response_type": "code", "scope": "openid menu bare",
        "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method": "S256"})
    page = request("GET", "/login?return_to=" + urllib.parse.quote(to, safe=""))[1]
    check("The login says which application it is for", "to go on to <strong>Tea &amp; Co</strong>" in page)
    sid = join("cleo")
    request("POST", "/account/domains/cafe/join", {}, sid)
    page = request("GET", to, cookie=sid)[1]
    check("The consent page names it, and says what it may do", "Tea &amp; Co wants" in page and
          "See the menu &amp; prices<small>menu" in page and "Know that it's you" in page.replace("&#39;", "'"), page[-1500:])
    check("... or the scope itself, if nobody described it", "<span>bare<small></small>" in page)


def test_roles(server):
    sid = join("rose")
    user = next(u["user_id"] for u in api("GET", "/api/v1/users?q=rose")["users"])
    api("POST", "/api/v1/scopes", {"name": "api:write", "domain_id": "test"})
    api("POST", "/api/v1/roles", {"name": "editor", "domain_id": "test",
                                  "scopes": ["api:read", "api:write"]})
    api("PUT", "/api/v1/clients/app", {"allowed_scopes": ["api:read", "api:write"]})

    def scope_of(sid):
        return token({**oauth_login(sid, "api:read api:write")})[1].get("scope")

    check("A user gets only what their role gives", scope_of(sid) == "api:read", scope_of(sid))
    page = request("GET", "/oauth/authorize?response_type=code&client_id=app&state=s"
                   f"&redirect_uri={CALLBACK}&scope=api:read%20api:write"
                   f"&code_challenge={'a' * 43}&code_challenge_method=S256", cookie=sid)[1]
    check("... and is only asked for that", "api:read" in page and "api:write" not in page)
    path = f"/api/v1/users/{user}/roles"
    status = request("POST", path, body={"role": "editor"})[0]
    check("A role is given in a domain", status == 400, status)
    api("POST", path, {"role": "editor", "domain_id": "test"})
    status, t = token(oauth_login(sid, "api:read api:write"))
    check("Another role gives more", t.get("scope") == "api:read api:write", t)
    api("DELETE", f"{path}/editor?domain_id=test")
    status, t = refresh(t["refresh_token"])
    check("... until it is taken", t.get("scope") == "api:read", t)
    status, t = refresh(t["refresh_token"])
    check("... and it doesn't come back by itself", t.get("scope") == "api:read" and
          not api("GET", path)["roles"], t)

    api("PUT", "/api/v1/domains/test", {"members_only": True})
    status, page, _, _ = request("POST", "/oauth/authorize", authorize_form(), sid)
    check("A domain for members lets nobody else in", status >= 400 and "no access" in page,
          (status, page[-300:]))
    check("... nor stay in", refresh(t["refresh_token"])[1].get("error") == "invalid_grant")
    api("POST", path, {"role": "user", "domain_id": "test"})
    check("... and members", scope_of(sid) == "api:read")
    api("PUT", "/api/v1/domains/test", {"members_only": False})


def authorize_form():
    return {"response_type": "code", "client_id": "app", "redirect_uri": CALLBACK,
            "scope": "api:read", "state": "s", "code_challenge": "a" * 43,
            "code_challenge_method": "S256"}


def test_other_sites(server):
    sid = join("cora")

    def post(path="/oauth/authorize", form=None, **headers):
        return request("POST", path, form or authorize_form(), sid,
                       headers={k.replace("_", "-"): v for k, v in headers.items()})[0]

    bad = [dict(Origin="https://evil.example"), dict(Origin="null"),
           dict(Origin="http://evil.localhost:18766", Sec_Fetch_Site="same-site"),
           dict(Origin=f"http://localhost:{PORT + 1}"), dict(Origin=HERE + ".evil.example"),
           dict(Sec_Fetch_Site="cross-site"), dict(Sec_Fetch_Site="same-site")]
    for headers in bad:
        check(f"A form from another site isn't taken ({headers})", post(**headers) == 403)
    for path in ("/login", "/logout", "/oauth/device", "/account/delete", "/admin/login",
                 "/account/domains/test/join"):
        status = post(path, {"username": "cora"}, Origin="https://evil.example")
        check(f"... nor at {path}", status == 403, status)
    check("... and the user is still there", request("GET", "/account", cookie=sid)[0] == 200)
    good = [dict(Origin=HERE), dict(Origin=f"http://127.0.0.1:{PORT}"), dict(Sec_Fetch_Site="none"),
            dict(Origin="null", Sec_Fetch_Site="same-origin"), {}]
    for headers in good:
        check(f"The server's own is ({headers})", post(**headers) == 302)
    status = post("/oauth/token", {"grant_type": "x"}, Origin="https://app.example")
    check("Pages of applications can ask for tokens", status == 400, status)


def test_texts(_):
    """What is too long is refused, and not cut and saved."""
    def status(method, path, **body):
        return request(method, path, body=body)

    uid = next(u["user_id"] for u in api("GET", "/api/v1/users?limit=100")["users"])
    long = "n" * 33
    for method, path, body in [
            ("PUT", f"/api/v1/users/{uid}", {"username": long}),
            ("PUT", f"/api/v1/users/{uid}", {"display_name": "d" * 128}),
            ("PUT", f"/api/v1/users/{uid}", {"display_name": 7}),
            ("POST", "/api/v1/usernames/blocked", {"username": long}),
            ("POST", "/api/v1/usernames/reserved", {"username": long}),
            ("POST", "/api/v1/usernames/reserved/batch", {"items": [{"username": long}]}),
            ("POST", "/api/v1/invites", {"reserved_username": long}),
            ("POST", "/api/v1/invites", {"reserved_username": "No Name"}),
            ("POST", "/api/v1/invites", {"email": "x@example.com"})]:
        got, text, _, _ = status(method, path, **body)
        check(f"{path.split('/')[3]} refuses {str(body)[:34]}", got in (400, 409), (got, text))
    code = api("POST", "/api/v1/invites", {"reserved_username": "nina"})["code"]
    got = api("DELETE", "/api/v1/usernames/reserved/nina")
    check("Freeing a name says which invite it was for", got.get("cleared_invite") == code, got)
    invite = next(i for i in api("GET", "/api/v1/invites?limit=100")["invites"] if i["code"] == code)
    check("... which is for any name now", not invite.get("reserved_username"), invite)

    # Long failed logins, which need no account: the log is still whole
    for _ in range(120):
        request("POST", "/login", {"username": "x" * 40}, headers={"User-Agent": '"' * 250})
    got, text, _, _ = request("GET", "/api/v1/logs?limit=250&dir=desc")
    events = json.loads(text)["events"]
    check("The log is whole, whatever it has", got == 200 and len(events) >= 120, (got, len(text)))
    for path in ("users?status=1,", "users?status=x", "users?q=%25", "sessions?method=a,b", "logs?type=%25"):
        got, text, _, _ = request("GET", f"/api/v1/{path}")
        check(f"{path} is answered", got == 200 and json.loads(text), (got, text[:200]))

    for i in range(70):
        api("POST", "/api/v1/domains", {"domain_id": f"d{i}", "display_name": f"D{i}",
                                        "default_role": "r", "roles": {"r": {"scopes": []}},
                                        "discoverable": True})
    got = json.loads(request("GET", "/account/domains.json", cookie=join("nora"))[1])["domains"]
    check("... and offered to a user", len({d["domain_id"] for d in got}) >= 70, len(got))
    for i in range(260):
        api("POST", "/api/v1/clients", {"client_id": f"many{i}", "domain_id": "d1"})
    got = api("GET", "/api/v1/domains/d1")
    check("A domain says all of its clients", len(got["client_ids"]) == 260, len(got["client_ids"]))
    for _ in range(2):
        join("olga" + str(_))
    users = [u for u in api("GET", "/api/v1/users?limit=250")["users"] if u["username"].startswith("olga")]
    for u in users:
        api("PUT", f"/api/v1/users/{u['user_id']}", {"email": "shared@example.com"})
    api("PUT", f"/api/v1/users/{users[0]['user_id']}", {"email_verified": True})
    got = request("PUT", f"/api/v1/users/{users[1]['user_id']}",
                  body={"email_verified": True, "status": 2, "display_name": "Half"})
    name = api("GET", f"/api/v1/users/{users[1]['user_id']}")
    check("An address that is somebody else's is refused before anything is saved",
          got[0] == 409 and name["display_name"] != "Half" and name["status"] != 2, (got, name))
    got = api("GET", "/api/v1/domains?limit=100")
    check("More than 64 domains are listed", len(got["domains"]) == got["total"] > 70,
          (len(got["domains"]), got["total"]))


def test_logins_end(server):
    sid = join("lena")
    user = next(u["user_id"] for u in api("GET", "/api/v1/users?q=lena")["users"])
    api("PUT", "/api/v1/clients/app", {"allowed_scopes": ["api:read"]})
    api("POST", "/api/v1/clients", {"client_id": "ex", "client_secret": "s", "domain_id": "test",
                                    "allowed_scopes": ["api:read"], "grant_types": ["token_exchange"]})

    def new_login():
        return token(oauth_login(sid, "openid api:read"))[1]

    def userinfo(t):
        return request("GET", "/oauth/userinfo", headers={"Authorization": f"Bearer {t}"})[0]

    def exchange(t):
        return token({"grant_type": EXCHANGE, "client_id": "ex", "client_secret": "s",
                      "subject_token": t, "scope": "api:read",
                      "subject_token_type": "urn:ietf:params:oauth:token-type:access_token"})

    t = new_login()
    status, x = exchange(t["access_token"])
    check("A token is exchanged", status == 200 and x["expires_in"] <= t["expires_in"], x)
    check("... for one that isn't for user data", userinfo(x["access_token"]) == 403)
    check("The user's own is", userinfo(t["access_token"]) == 200)

    sessions = api("GET", f"/api/v1/users/{user}/sessions")["sessions"]
    check("Admins don't see the cookies of sessions", len(sessions) == 1 and
          sessions[0]["session_id"] != sid and
          request("GET", "/account", cookie=sessions[0]["session_id"])[0] == 302, sessions)
    if STORE.startswith("sqlite:"):
        base = STORE.removeprefix("sqlite:")
        data = b"".join(p.read_bytes() for p in map(pathlib.Path, (base, base + "-wal"))
                        if p.exists())
        check("Neither cookies nor refresh tokens are in the database", sid.encode() not in data and
              t["refresh_token"].encode() not in data)

    api("DELETE", f"/api/v1/users/{user}/sessions")
    check("Revoking all sessions ends the applications' too",
          request("GET", "/account", cookie=sid)[0] == 302 and
          refresh(t["refresh_token"])[0] == 400 and userinfo(t["access_token"]) == 401 and
          exchange(x["access_token"])[0] == 400)

    sid = join("rita")
    _, codes = enroll(sid)
    t = new_login()
    _, _, fresh, _ = request("POST", "/recover", {"username": "rita", "recovery_code": codes[0]})
    check("A recovery ends all that was before", fresh and
          request("GET", "/account", cookie=sid)[0] == 302 and refresh(t["refresh_token"])[0] == 400)


def test_addresses(server):
    """An address belongs to who has verified it."""
    def add(name, **more):
        return request("POST", "/api/v1/users", body={
            "username": name, "display_name": name, "email": "same@example.com", **more})[0]

    check("Two may claim an address", (add("ada"), add("adb")) == (201, 201))
    got = at_once(lambda i: add(f"adc{i}", email_verified=1), range(8))
    check("... but one is its owner", got.count(201) == 1, got)
    page = login("adc" + str(got.index(201)))[1]
    check("The login page doesn't tell the address", "We sent a code" in page and "example.com" not in page,
          page[-600:])
    bad = [{"username": "Bad Name"}, {"username": "x" * 40}, {"status": 9}, {"totp_secret": "zz"},
           {"totp_secret": "abc"}]
    got = [request("POST", "/api/v1/users", body={"username": "ok", "display_name": "n", **b})[0]
           for b in bad]
    check("Users that make no sense aren't added", set(got) == {400}, got)


def test_failing_store(server):
    """What the store can't say isn't said: apps would log their users out."""
    if not STORE.startswith("sqlite:"):
        return
    t = token(oauth_login(join("faye")))[1]
    db = sqlite3.connect(STORE.removeprefix("sqlite:"), isolation_level=None)
    db.execute("ALTER TABLE clients RENAME TO away")
    status, text, _, _ = request("POST", "/oauth/token", {
        "grant_type": "refresh_token", "client_id": "app", "refresh_token": t["refresh_token"]})
    listed = request("GET", "/api/v1/clients")[0]
    db.execute("ALTER TABLE away RENAME TO clients")
    check("While the store fails, a login isn't said to be over", status == 503 and
          "temporarily" in text, (status, text))
    check("... nor a list empty", listed == 503, listed)
    check("... and all goes on after it", refresh(t["refresh_token"])[0] == 200)
    db.execute("ALTER TABLE settings RENAME TO away")
    ready = request("GET", "/api/v1/ready")[0]
    db.execute("ALTER TABLE away RENAME TO settings")
    check("The server says that it isn't ready", ready == 503, ready)

    copy = server.config.with_name("copy.db")
    args = [server.args[0], "--store", STORE, "--backup", copy]
    r = subprocess.run(args, capture_output=True)
    names = {n for n, in sqlite3.connect(copy).execute("SELECT username FROM users")}
    check("A backup of the running server has everything", r.returncode == 0 and "faye" in names,
          r.stderr)
    check("... for its owner only, and doesn't replace another",
          copy.stat().st_mode & 0o77 == 0 and subprocess.run(args, capture_output=True).returncode)


def test_odd_requests(server):
    status = exchange(b'POST /api/v1/clients HTTP/1.1\r\nAuthorization: Bearer test-admin\r\n'
                      b'Content-Length: 17\r\n\r\n{"client_id": "ha')
    check("Half a request changes nothing", b" 400 " in status[:20], status[:80])
    exchange(b"POST /login HTTP/1.1\r\nUser-Agent: \xff\xfe odd\r\nContent-Length: 15\r\n\r\n"
             b"username=nobody7")
    logged = json.dumps(api("GET", "/api/v1/logs?limit=100&dir=desc"))
    check("A failed login is logged, whatever the client is", "odd" in logged, logged[:300])
    for bad in (["--store=memory"], ["--port"], ["--port", "80x"], ["--bind", "here"], ["x"]):
        r = subprocess.run([server.args[0], *bad], capture_output=True, timeout=5)
        check(f"The server doesn't start with {' '.join(bad)}", r.returncode, r.stderr[-200:])
    env = {**os.environ, "FORGO_AUTH_ADMIN_TOKEN": "dev-token"}
    r = subprocess.run([server.args[0], "--dev", "--issuer", "https://auth.example.com"],
                       env=env, capture_output=True, timeout=5)
    check("... nor with the token for development, for everybody", r.returncode, r.stderr[-200:])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        server = Server(tmp)
        server.start()
        print(f"store: {STORE.split(':')[0] or 'memory'}, workers: {authserver.WORKERS}")
        try:
            for test in (test_file, test_reload, test_types, test_pages, test_consent, test_roles, test_other_sites, test_logins_end, test_addresses, test_texts,
                         test_failing_store, test_odd_requests):
                test(server)
        except Exception:
            print("server log:\n" + server.log()[-3000:])
            raise
        finally:
            server.stop()
    finish()
