#!/usr/bin/env python3
"""What may be used once is used once, however many requests try.

Starts build/bin/forgo-auth-server and sends it parallel requests. See
authserver.py for STORE.
"""

import base64
import hashlib
import json
import pathlib
import time
import urllib.parse

from authserver import (CALLBACK, STORE, api, at_once, check, enroll, finish, fresh_step,
                        join, request, run, totp)

MANY = 16


def login(name, **form):
    _, page, sid, _ = request("POST", "/login", {"username": name, **form})
    return sid, page


def oauth_login(sid, scope="api:read"):
    verifier = "v" * 43
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    _, _, _, to = request("POST", "/oauth/authorize", {
        "response_type": "code", "client_id": "app", "redirect_uri": CALLBACK,
        "scope": scope, "state": "s", "code_challenge": challenge,
        "code_challenge_method": "S256"}, sid)
    code = urllib.parse.parse_qs(urllib.parse.urlparse(to).query)["code"][0]
    return {"grant_type": "authorization_code", "client_id": "app", "code": code,
            "redirect_uri": CALLBACK, "code_verifier": verifier}


def token(form):
    status, text, _, _ = request("POST", "/oauth/token", form)
    return status, json.loads(text)


def refresh(t):
    return token({"grant_type": "refresh_token", "client_id": "app", "refresh_token": t})


def test_invite():
    code = api("POST", "/api/v1/invites", {})["code"]

    def redeem(i):
        name = f"racer{i}"
        return request("POST", f"/invite/{code}", {
            "username": name, "display_name": name, "email": f"{name}@example.com"})[2]

    won = [s for s in at_once(redeem, range(MANY)) if s]
    users = api("GET", "/api/v1/users?limit=100")["users"]
    racers = [u for u in users if u["username"].startswith("racer")]
    check("One invite, one session", len(won) == 1, len(won))
    check("One invite, one account", len(racers) == 1, len(racers))


def test_code(sid):
    form = oauth_login(sid)
    won = [t for s, t in at_once(token, [form] * MANY) if s == 200]
    check("One login code, one token", len(won) == 1, len(won))
    # The others were sent by someone with a copy of the code
    status, t = refresh(won[0]["refresh_token"])
    check("A login code used twice ends the login", status == 400, t)


def test_refresh(sid):
    status, t = token(oauth_login(sid))
    check("Login gives a refresh token", status == 200 and t["refresh_token"], t)
    first = t["refresh_token"]
    for i in range(3):
        status, t = refresh(t["refresh_token"])
        check(f"Refresh {i + 1} works", status == 200 and t.get("refresh_token"), t)
    status, again = refresh(first)
    check("A used refresh token is refused", status == 400 and "access_token" not in again, again)
    status, again = refresh(t["refresh_token"])
    check("... and ends the login it came from", status == 400, again)

    for _ in range(5):
        _, t = token(oauth_login(sid))
        got = at_once(refresh, [t["refresh_token"]] * MANY)
        won = [r for s, r in got if s == 200]
        check("One refresh token, one rotation", len(won) == 1, len(won))
        status, t = refresh(won[0]["refresh_token"])
        check("... and the copies end the login", status == 400, t)


def test_device(sid):
    _, text, _, _ = request("POST", "/oauth/device/code", {"client_id": "tv"})
    d = json.loads(text)
    approve = {"user_code": d["user_code"], "answer": "approve"}
    status, _, _, to = request("POST", "/oauth/device", approve)
    check("Approving a device needs a login", status == 302 and "/login" in to, (status, to))
    status, page, _, _ = request("POST", "/oauth/device", {"user_code": d["user_code"]}, sid)
    check("The user is asked before a device is approved",
          status == 200 and 'value="approve"' in page, page[-500:])
    form = {"grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "tv", "device_code": d["device_code"]}
    status, t = token(form)
    check("... and it has no token until then", t.get("error") == "authorization_pending", t)
    request("POST", "/oauth/device", approve, sid)
    won = [r for s, r in at_once(token, [form] * MANY) if s == 200]
    check("One device code, one token", len(won) == 1, len(won))


def test_totp(sid):
    secret, codes = enroll(sid)
    check("TOTP is set up by whichever worker answers", len(codes) > 5, codes)
    if STORE.startswith("sqlite:"):
        base = STORE.removeprefix("sqlite:")
        data = b"".join(p.read_bytes() for p in map(pathlib.Path, (base, base + "-wal"))
                        if p.exists())
        check("The secret isn't in the database as it is",
              secret not in data and secret.hex().encode() not in data)

    code = totp(secret, fresh_step())
    won = [s for s, _ in at_once(lambda c: login("ann", totp_code=c), [code] * MANY) if s]
    check("One TOTP code, one login", len(won) == 1, len(won))

    # The next step's code is accepted too, a little early
    good = totp(secret, fresh_step() + 1)
    bad = f"{(int(good) + 1) % 10**6:06d}"
    at_once(lambda c: login("ann", totp_code=c), [bad] * 5)
    s, page = login("ann", totp_code=good)
    check("Five wrong codes lock the user", not s and "Too many failed" in page, page[-300:])

    def recover(c):
        return request("POST", "/recover", {"username": "ann", "recovery_code": c})[2]

    won = [s for s in at_once(recover, [codes[0]] * MANY) if s]
    check("One recovery code, one login", len(won) == 1, len(won))
    again = recover(codes[1])
    check("Another recovery code still works", again)
    return again  # what was before a recovery ends with it


def test_removed(sid):
    """A client that is deleted while its tokens are being changed leaves none."""
    client = {"client_id": "app", "domain_id": "test", "redirect_uri": CALLBACK,
              "confidential": False, "grant_types": ["authorization_code"],
              "allowed_scopes": ["api:read"]}
    alive = 0
    for _ in range(6):
        logins = [token(oauth_login(sid))[1]["refresh_token"] for _ in range(MANY)]

        def one(i):
            if i == MANY // 2:
                return api("DELETE", "/api/v1/clients/app") and None
            return refresh(logins[i])[1].get("refresh_token")

        left = [*logins, *filter(None, at_once(one, range(MANY)))]
        api("POST", "/api/v1/clients", client)
        alive += sum(refresh(t)[0] == 200 for t in left)
    check("What a deleted client had isn't there for its successor", alive == 0, alive)


def test_endings(sid):
    """Deleting a client while its users' logins are ended: neither fails."""
    uid = next(u["user_id"] for u in api("GET", "/api/v1/users?limit=100")["users"]
               if u["username"] == "ender")
    failed = []
    for _ in range(6):
        api("POST", "/api/v1/clients", {
            "client_id": "brief", "domain_id": "test", "redirect_uri": CALLBACK,
            "confidential": False, "grant_types": ["authorization_code"],
            "allowed_scopes": ["api:read"]})
        at_once(lambda _: token(oauth_login(sid)), range(MANY))
        got = at_once(lambda p: request("DELETE", p)[0],
                      ["/api/v1/clients/brief", f"/api/v1/users/{uid}/sessions"])
        failed += [g for g in got if g != 200]
        sid = join(f"end{len(failed)}x{_}")
        uid = next(u["user_id"] for u in api("GET", "/api/v1/users?limit=100")["users"]
                   if u["username"].startswith(f"end{len(failed)}x{_}"))
    check("Ending logins and deleting a client don't get in each other's way", not failed, failed)


def test_saved(sid):
    request("POST", "/account/display-name", {"display_name": "Ann Other"}, sid)
    users = api("GET", "/api/v1/users?limit=100")["users"]
    ann = next(u for u in users if u["username"] == "ann")
    check("A new display name is saved", ann["display_name"] == "Ann Other", ann)
    api("PUT", f"/api/v1/users/{ann['user_id']}", {"status": 2})
    status, _, _, to = request("GET", "/account", cookie=sid)
    check("A disabled user is logged out", status == 302 and "/login" in to, (status, to))


def test_disable():
    """Disabling a user while they change their name: they stay disabled."""
    lost = 0
    for i in range(10):
        name = f"quick{i}"
        sid = join(name)
        users = api("GET", "/api/v1/users?limit=100")["users"]
        uid = next(u["user_id"] for u in users if u["username"] == name)

        def act(n):
            if n == MANY // 2:
                api("PUT", f"/api/v1/users/{uid}", {"status": 2})
            else:
                request("POST", "/account/display-name", {"display_name": f"N{n}"}, sid)

        at_once(act, range(MANY))
        lost += api("GET", f"/api/v1/users/{uid}")["status"] != 2
    check("A name change doesn't undo a disabled account", not lost, f"{lost} of 10")


def test_injection():
    """What a client or user writes stays inside its own field."""
    evil = 'x","admin":true,"y":"'
    status, _, _, _ = request("POST", "/api/v1/clients", body={
        "client_id": evil, "domain_id": "test", "redirect_uri": CALLBACK})
    if status < 300:
        _, text, _, _ = request("GET", "/api/v1/clients")
        ids = [c["client_id"] for c in json.loads(text)["clients"]]
        check("A client id is written as text", evil in ids, ids)
    else:
        check("A client id with quotes is refused", status == 400, status)
    code = api("POST", "/api/v1/invites", {})["code"]
    status, _, sid, _ = request("POST", f"/invite/{code}", {
        "username": evil, "display_name": evil, "email": f"{evil}@example.com"})
    check("A username with quotes is refused", not sid, status)


def test_killed(server):
    """The supervisor is killed: the workers stop, and what was saved stays."""
    api("POST", "/api/v1/clients", {"client_id": "kept", "domain_id": "test",
                                    "redirect_uri": CALLBACK})
    server.process.kill()
    server.process.wait(10)
    for _ in range(50):
        try:
            request("GET", "/api/v1/health")
            time.sleep(0.2)
        except OSError:
            break
    else:
        check("The workers stop when the supervisor is killed", False, "still answering")
        return
    check("The workers stop when the supervisor is killed", True)
    server.start()
    check("What was saved is still there",
          json.loads(request("GET", "/api/v1/clients/kept")[1]).get("client_id") == "kept")


def tests(server):
    sid = join("ann")
    test_invite()
    test_code(sid)
    test_refresh(sid)
    test_device(sid)
    test_removed(sid)
    test_endings(join("ender"))
    test_saved(test_totp(sid))
    test_disable()
    test_injection()
    if STORE:
        test_killed(server)


if __name__ == "__main__":
    run([tests])
    finish()
