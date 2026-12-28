"""A forgo-auth-server for a test to run against.

STORE=sqlite:PATH or postgres://... runs it on that store, with several
workers, which share nothing but the store. The store must be empty.
"""

import atexit
import base64
import hmac
import http.client
import json
import os
import pathlib
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parent.parent
PORT = 18766
TOKEN = "test-admin"
STORE = os.environ.get("STORE", "")
WORKERS = 4 if STORE else 1  # each worker has a memory store of its own
CALLBACK = "http://localhost:9999/callback"

# The store belongs to one key, however many servers a test starts on it
KEY = base64.b64encode(os.urandom(32)).decode()

failures = 0


def check(name, ok, detail=""):
    global failures
    failures += not ok
    print(f"  {'PASS' if ok else 'FAIL'} {name}{'' if ok else f': {detail}'}")


def request(method, path, form=None, cookie=None, body=None, headers=None, token=None):
    headers = dict(headers or {})
    if form is not None:
        body = urllib.parse.urlencode(form)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        body = json.dumps(body)
        headers["Content-Type"] = "application/json"
    if path.startswith("/api/"):
        headers["Authorization"] = f"Bearer {token or TOKEN}"
    if cookie:
        headers["Cookie"] = f"forgo_sid={cookie}"
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
    c.request(method, path, body, headers)
    r = c.getresponse()
    text = r.read().decode()
    sid = re.search(r"forgo_sid=([^;]+)", r.getheader("Set-Cookie") or "")
    c.close()
    return r.status, text, sid and sid[1], r.getheader("Location") or ""


def connect(data=b""):
    s = socket.create_connection(("127.0.0.1", PORT), 10)
    s.sendall(data)
    return s


def exchange(data):
    with connect(data) as s:
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    return out


def at_once(f, args):
    with ThreadPoolExecutor(len(args)) as pool:
        return list(pool.map(f, args))


def api(method, path, body=None):
    status, text, _, _ = request(method, path, body=body)
    assert status < 300, (path, status, text)
    return json.loads(text)


def join(name):
    """A new user, by an invite: the session it gives."""
    code = api("POST", "/api/v1/invites", {})["code"]
    form = {"username": name, "display_name": name, "email": f"{name}@example.com"}
    _, _, sid, _ = request("POST", f"/invite/{code}", form)
    assert sid, f"no session for {name}"
    return sid


def totp(secret, step):
    h = hmac.digest(secret, struct.pack(">Q", step), "sha1")
    at = h[-1] & 15
    return f"{(struct.unpack('>I', h[at:at + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def fresh_step():
    """The current TOTP step, with time left in it for a test."""
    if time.time() % 30 > 20:
        time.sleep(30 - time.time() % 30 + 0.5)
    return int(time.time()) // 30


def enroll(sid):
    """Set up TOTP: the secret, and the recovery codes. The code of the current
    step can still log in."""
    _, page, _, _ = request("GET", "/account/totp/setup", cookie=sid)
    raw = base64.b32decode(re.search(r"<code[^>]*>([A-Z2-7]{32})</code>", page)[1])
    status, page, _, _ = request("POST", "/account/totp/setup",
                                 {"totp_code": totp(raw, fresh_step() - 1)}, sid)
    codes = re.search(r"[2-9A-Z]{6,}(?:\n[2-9A-Z]{6,})+", page)
    assert status == 200 and codes, page[-800:]
    return raw, codes[0].split("\n")



CONFIG = {
    "port": PORT, "signing_alg": "EdDSA", "admin_token": TOKEN,
    "device_poll_interval": 0,
    "domains": [{
        "domain_id": "test", "display_name": "Test",
        "audience_url": f"http://localhost:{PORT}", "default_role": "user",
        "scopes": {"api:read": "Read"},
        "roles": {"user": {"scopes": ["api:read"]}},
        "client_ids": ["app", "tv"]}],
    "clients": [
        {"client_id": "app", "redirect_uri": CALLBACK, "confidential": False,
         "domain_id": "test", "allowed_scopes": ["api:read"],
         "grant_types": ["authorization_code", "refresh_token"]},
        {"client_id": "tv", "confidential": False, "domain_id": "test",
         "allowed_scopes": ["api:read"], "grant_types": ["device_code"]}]}


class Server:
    """Started by start(), as often as a test likes. log() is what it wrote."""

    def __init__(self, tmp, **config):
        self.config = pathlib.Path(tmp, "config.json")
        self.config.write_text(json.dumps({**CONFIG, **config}))
        # One key for every worker
        key = pathlib.Path(tmp, "key.pem")
        if not key.exists():
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", key],
                           check=True, capture_output=True)
        self.args = [ROOT / "build/bin/forgo-auth-server", "--config", self.config,
                     "--key", key, "--workers", str(WORKERS)]
        if STORE:
            self.args += ["--store", STORE]
        self.env = {**os.environ, "FORGO_AUTH_ENCRYPTION_KEY": KEY}
        self.env.pop("FORGO_AUTH_ENCRYPTION_KEY_OLD", None)
        self.logfile = pathlib.Path(tmp, "log")
        self.process = None

    def log(self):
        return self.logfile.read_text(errors="replace")

    def start(self):
        # Another server on this port would answer some of the requests
        try:
            request("GET", "/api/v1/health")
        except OSError:
            pass
        else:
            sys.exit(f"something else answers on port {PORT}")
        with open(self.logfile, "a") as log:
            self.process = subprocess.Popen(self.args, env=self.env, stdout=log, stderr=log)
        atexit.register(self.process.terminate)  # if the test fails before it stops it
        for _ in range(50):
            try:
                if request("GET", "/api/v1/health")[0] == 200:
                    return
            except OSError:
                time.sleep(0.2)
        self.stop()
        sys.exit(f"the server didn't start:\n{self.log()}")

    def refuses(self):
        """Start it, expecting that it doesn't: what it says, or None if it runs."""
        try:
            r = subprocess.run(self.args, env=self.env, capture_output=True, timeout=5)
        except subprocess.TimeoutExpired:
            return None
        return r.stderr.decode() if r.returncode else None

    def stop(self):
        self.process.terminate()
        self.process.wait(20)


def run(tests, **config):
    """Run the tests in order against one server: each is called with it."""
    with tempfile.TemporaryDirectory() as tmp:
        server = Server(tmp, **config)
        server.start()
        print(f"store: {STORE.split(':')[0] or 'memory'}, workers: {WORKERS}")
        try:
            for test in tests:
                test(server)
        except Exception:
            print("server log:\n" + server.log()[-3000:], file=sys.stderr)
            raise
        finally:
            server.stop()


def finish():
    print(f"  Failed: {failures}")
    sys.exit(failures > 0)
