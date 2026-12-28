#!/usr/bin/env python3
"""Keys: the wrong ones, changing them, and the same ones for every worker.

See authserver.py for STORE.
"""

import base64
import json
import os
import pathlib
import signal
import socket
import subprocess
import tempfile
import time

from authserver import (CONFIG, PORT, STORE, TOKEN, WORKERS, Server, api, at_once, check, finish,
                        join, request)

MANY = 24
KEY, OLD = "FORGO_AUTH_ENCRYPTION_KEY", "FORGO_AUTH_ENCRYPTION_KEY_OLD"


def new_key():
    return base64.b64encode(os.urandom(32)).decode()


def jwks(_=None):
    keys = json.loads(request("GET", "/.well-known/jwks.json")[1])["keys"]
    return sorted(k["kid"] for k in keys)


def token(_=None):
    r = json.loads(request("POST", "/oauth/token", {
        "grant_type": "client_credentials", "client_id": "svc",
        "client_secret": "svc-secret-svc-secret", "scope": "api:read"})[1])
    return r["access_token"]


def kid_of(jwt):
    head = jwt.split(".")[0]
    return json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))["kid"]


def active(jwt):
    return json.loads(request("POST", "/oauth/introspect", {"token": jwt}, headers={
        "Authorization": "Bearer test-admin"})[1])["active"]


def test_signing_keys(server, keyring):
    server.start()
    first = jwks()
    old = token()
    check("One key at first, saved in the keyring",
          first == [kid_of(old)] and first[0] in (keyring / "keyring.json").read_text())

    new = api("POST", "/api/v1/keys/signing/rotate")["kid"]
    check("After rotating, every worker has both keys",
          all(k == sorted([*first, new]) for k in at_once(jwks, range(MANY))))
    tokens = at_once(token, range(MANY))
    check("... and signs with the new one", {kid_of(t) for t in tokens} == {new})
    check("... and takes what the old one signed", all(at_once(active, [old] * MANY)))

    api("POST", f"/api/v1/keys/signing/{first[0]}/retire")
    check("After retiring, no worker takes what it signed",
          not any(at_once(active, [old] * MANY)))
    check("... nor offers it", all(k == [new] for k in at_once(jwks, range(MANY))))
    pems = [p.name for p in keyring.glob("*.pem")]
    check("... and its private part is deleted", pems == [f"key-{new}.pem"], pems)
    modes = {oct(p.stat().st_mode & 0o777) for p in keyring.iterdir()}
    check("Only the owner can read the keyring", modes == {"0o600"}, modes)

    server.stop()
    server.start()
    check("A retired key stays retired, though --key names it", jwks() == [new], jwks())
    check("... and what it signed stays invalid", not active(old))
    if STORE:
        check("What the new one signed is still valid", active(tokens[0]))

    got = [request("POST", "/api/v1/keys/signing/rotate")[0] for _ in range(5)]
    check("There are four keys at most", got == [200, 200, 200, 409, 409], got)
    check("No key is made that isn't saved",
          all(k in (keyring / "keyring.json").read_text() for k in jwks()) and len(jwks()) == 4)
    signs = kid_of(token())
    api("POST", f"/api/v1/keys/signing/{next(k for k in jwks() if k != signs)}/retire")
    os.chmod(keyring, 0o500)
    status = request("POST", "/api/v1/keys/signing/rotate")[0]
    after = at_once(jwks, range(MANY))
    os.chmod(keyring, 0o700)
    if os.getuid():
        check("A key that can't be saved isn't used", status == 409 and
              all(len(k) == 3 for k in after), (status, after[0]))
    server.stop()


def test_configured_key(server, keyring):
    """The key of --key, when the keyring has others."""
    kept = jwks_of(keyring)
    pem = pathlib.Path(server.args[server.args.index("--key") + 1])
    before = pem.read_bytes()
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", pem],
                   check=True, capture_output=True)
    server.start()
    extra = set(jwks()) - set(kept)
    check("A configured key that isn't in the keyring only verifies",
          len(extra) == 1 and kid_of(token()) not in extra, extra)
    status, text, _, _ = request("POST", f"/api/v1/keys/signing/{extra.pop()}/retire")
    check("... and can be retired", status == 200 and
          all(k == kept for k in at_once(jwks, range(MANY))), (status, text))

    # A keyring that can't be read for a moment, and has one key less after it
    file = keyring / "keyring.json"
    ring = json.loads(file.read_text())
    gone = next(k for k in ring["signing_keys"] if k["status"] == "verify_only")
    gone["status"] = "retired"
    new = keyring / "new"
    new.write_text(json.dumps(ring))
    new.chmod(0)
    new.rename(file)
    at_once(jwks, range(MANY))
    file.chmod(0o600)
    time.sleep(1.1)
    if os.getuid():
        check("A keyring that couldn't be read is read again",
              not any(gone["kid"] in k for k in at_once(jwks, range(MANY))))
    server.stop()
    pem.write_bytes(before)


def jwks_of(keyring):
    ring = json.loads((keyring / "keyring.json").read_text())
    return sorted(k["kid"] for k in ring["signing_keys"] if k["status"] != "retired")


def test_admin_token(server):
    """A replaced admin token is of no more use, whatever happens later."""
    def status(token):
        return request("GET", "/api/v1/clients", headers={"X": "1"}, token=token)[0]

    config = json.loads(server.config.read_text())
    server.start()
    server.config.write_text(json.dumps({**config, "admin_token": "another-admin-token"}))
    r = request("POST", "/api/v1/config/reload")
    time.sleep(1)
    got = {status("another-admin-token") for _ in range(MANY)}
    check("A new admin token counts for every worker", r[0] == 200 and got == {200}, got)
    if STORE:
        workers = subprocess.run(["pgrep", "-P", str(server.process.pid)],
                                 capture_output=True, text=True).stdout.split()
        for pid in workers:
            os.kill(int(pid), signal.SIGKILL)
        time.sleep(1)
        old = {status(TOKEN) for _ in range(MANY)}
        new = {status("another-admin-token") for _ in range(MANY)}
        check("... and for workers that are started later", (old, new) == ({401}, {200}), (old, new))
        # A reload that comes while the supervisor starts one again
        server.config.write_text(json.dumps({**config, "admin_token": "a-third-admin-token"}))
        workers = subprocess.run(["pgrep", "-P", str(server.process.pid)],
                                 capture_output=True, text=True).stdout.split()
        os.kill(int(workers[0]), signal.SIGKILL)
        time.sleep(0.3)
        server.process.send_signal(signal.SIGHUP)
        time.sleep(4)
        got = {status("a-third-admin-token") for _ in range(MANY)}
        check("... also if one is just being started", got == {200}, got)
    server.stop()
    server.config.write_text(json.dumps(config))


def test_no_keyring(server):
    server.start()
    status, text, _, _ = request("POST", "/api/v1/keys/signing/rotate")
    check("Without a keyring there is no rotation", status == 409 and "keyring_path" in text, text)
    server.stop()


def test_encryption_key(server):
    for bad in ("c2hvcnQ=", "not base64", new_key() + "AAAA"):
        server.env[KEY] = bad
        said = server.refuses()
        check(f"An encryption key like {bad[:10]!r}... is refused",
              said and "32 bytes" in said, said)
    server.env[KEY] = "Zm9yZ28tZGV2LWVuY3J5cHRpb24ta2V5LTMyYnl0ZXM="
    server.args += ["--issuer", "https://auth.example.com"]
    said = server.refuses()
    check("The key of docker-compose.yml is refused in public",
          said and "development" in said, said)
    del server.args[-2:]
    server.env[KEY] = new_key()
    if not STORE:
        return
    del server.env[KEY]
    said = server.refuses()
    check("A store that lasts needs an encryption key", said and "isn't set" in said, said)

    first, second = new_key(), new_key()
    server.env[KEY] = first
    server.start()
    sid = join("kim")
    server.stop()
    server.env[KEY] = second
    said = server.refuses()
    check("The store's key can't be mistaken", said and "another key" in said, said)
    server.env[OLD] = first
    server.start()
    page = request("GET", "/account", cookie=sid)[1]
    check("The key is changed, and the data still there", "k**@example.com" in page)
    server.stop()
    del server.env[OLD]
    server.start()
    check("... also without the old one",
          "k**@example.com" in request("GET", "/account", cookie=sid)[1])
    server.stop()
    server.env[KEY] = first
    check("The old key is of no more use", server.refuses())
    server.env[KEY] = second


def test_webhook(tmp):
    said = Server(tmp, email_webhook="https://mail.example/hook",
                  email_webhook_secret="s" * 32).refuses()
    check("An https webhook isn't sent to in plain text", said and "TLS" in said, said)
    said = Server(tmp, email_webhook="http://127.0.0.1:1/").refuses()
    check("A webhook needs a secret of its own", said and "WEBHOOK_SECRET" in said, said)


def test_proxy(tmp):
    server = Server(tmp, trusted_proxies="10.0.0.1")
    server.start()
    for _ in range(3):
        request("GET", "/login", headers={"X-Forwarded-For": "192.0.2.1"})
    n = server.log().count("isn't in trusted_proxies")
    check("A proxy that isn't trusted is named in the log, once", 1 <= n <= WORKERS, n)
    server.stop()


def test_start(server):
    """What is settled at the start, and stays at a reload."""
    pem = subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519"],
                         capture_output=True, check=True, text=True).stdout
    args = list(server.args)
    at = args.index("--key")
    server.args = args[:at] + args[at + 2:] + ["--issuer", "https://auth.example.com"]
    server.env["FORGO_AUTH_KEY_PEM"] = "nonsense"
    said = server.refuses()
    check("A signing key that isn't one is refused", said and "KEY_PEM" in said, said)
    server.env["FORGO_AUTH_KEY_PEM"] = pem
    server.start()
    kids = jwks()

    def cookie(_=None):
        s = socket.create_connection(("127.0.0.1", PORT), 10)
        s.sendall(b"POST /admin/login HTTP/1.1\r\nContent-Length: 16\r\n\r\ntoken=test-admin")
        return s.recv(4096).decode()

    check("With an https issuer cookies are secure", "; Secure" in cookie())
    api("POST", "/api/v1/config/reload")
    server.process.send_signal(signal.SIGHUP)
    time.sleep(1)
    check("... also after a reload", all("; Secure" in c for c in at_once(cookie, range(MANY))))
    issuer = json.loads(request("GET", "/.well-known/openid-configuration")[1])["issuer"]
    check("... and the issuer is the same", issuer == "https://auth.example.com", issuer)
    server.stop()
    server.start()
    check("The key from the environment is the same at each start", jwks() == kids and len(kids) == 1)
    server.stop()
    server.args = args
    del server.env["FORGO_AUTH_KEY_PEM"]


with tempfile.TemporaryDirectory() as tmp:
    print(f"store: {STORE.split(':')[0] or 'memory'}, workers: {WORKERS}")
    test_webhook(tmp)
    if not STORE:
        test_proxy(tmp)
    server = Server(tmp, clients=[*CONFIG["clients"], {
        "client_id": "svc", "domain_id": "test", "client_secret": "svc-secret-svc-secret",
        "confidential": True, "grant_types": ["client_credentials"],
        "allowed_scopes": ["api:read"]}])
    test_encryption_key(server)
    test_start(server)
    test_admin_token(server)
    test_no_keyring(server)
    keyring = pathlib.Path(tmp, "keyring")
    server.env["FORGO_AUTH_KEYRING_PATH"] = str(keyring)
    test_signing_keys(server, keyring)
    test_configured_key(server, keyring)
finish()
