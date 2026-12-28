#!/usr/bin/env python3
"""
Minimal OAuth 2.0 demo client — demonstrates the authorization code + PKCE flow.

No dependencies beyond the Python 3 standard library.

Usage:
    python3 server.py [PORT] [FORGO_PORT]
"""

import hashlib, base64, html, os, sys, json, urllib.request, urllib.parse, urllib.error
from http.server import HTTPServer, BaseHTTPRequestHandler

DEMO_PORT  = int(sys.argv[1]) if len(sys.argv) > 1 else 9090
FORGO_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
CLIENT_ID  = "demo-web-app"
REDIRECT   = f"http://localhost:{DEMO_PORT}/callback"
AUTH_URL   = f"http://localhost:{FORGO_PORT}/oauth/authorize"
# Use 127.0.0.1 for server-to-server calls — forgo binds AF_INET (IPv4)
# and 'localhost' may resolve to ::1 (IPv6) first on macOS, causing delays.
TOKEN_URL  = f"http://127.0.0.1:{FORGO_PORT}/oauth/token"
SCOPE      = "openid profile"

# In-memory PKCE store (code_verifier keyed by state). A real app keeps both in
# the session of the browser that started, so that nobody else can finish.
_pkce = {}


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def gen_pkce():
    verifier = b64url(os.urandom(32))
    challenge = b64url(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge


PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>forgo demo</title>
<style>
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
:root {
  --bg: #09090b; --bg-1: #111113; --border: #27272a;
  --fg: #fafafa; --fg-2: #a1a1aa; --fg-3: #71717a;
  --accent: #6d9cff; --accent-h: #5586f0;
  --success: #22c55e; --danger: #ef4444;
  --mono: 'SF Mono', ui-monospace, monospace;
  --sans: system-ui, -apple-system, sans-serif;
  --radius: 8px;
}
body { font-family: var(--sans); background: var(--bg); color: var(--fg);
       min-height: 100vh; display: flex; justify-content: center; padding: 80px 20px; }
.app { max-width: 520px; width: 100%; }
h1 { font-size: 1.5rem; font-weight: 700; letter-spacing: -0.02em; }
.sub { color: var(--fg-3); font-size: 0.9rem; margin-top: 4px; }
.card { background: var(--bg-1); border: 1px solid var(--border); border-radius: var(--radius);
        padding: 24px; margin-top: 24px; }
.btn { display: inline-flex; align-items: center; gap: 6px; font-family: var(--sans);
       font-size: 0.875rem; font-weight: 600; background: var(--accent); color: var(--bg);
       border: none; border-radius: var(--radius); padding: 12px 28px; cursor: pointer;
       text-decoration: none; transition: background 150ms; }
.btn:hover { background: var(--accent-h); }
pre { background: var(--bg); border: 1px solid var(--border); border-radius: 6px;
      padding: 16px; overflow-x: auto; font-family: var(--mono); font-size: 0.8rem;
      color: var(--fg-2); line-height: 1.6; margin-top: 16px; white-space: pre-wrap;
      word-break: break-all; }
.label { font-size: 0.7rem; letter-spacing: 0.06em;
         color: var(--fg-3); font-weight: 600; margin-bottom: 8px; }
.ok { color: var(--success); } .err { color: var(--danger); }
.step { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }
.num { width: 28px; height: 28px; border-radius: 50%%; background: var(--accent);
       color: var(--bg); display: flex; align-items: center; justify-content: center;
       font-size: 0.75rem; font-weight: 700; flex-shrink: 0; }
.step-text { color: var(--fg-2); font-size: 0.85rem; }
</style>
</head>
<body>
<div class="app">
  <h1>forgo demo</h1>
  <p class="sub">OAuth 2.0 Authorization Code + PKCE</p>
  <div class="card">
    <div class="step"><div class="num">1</div><div class="step-text">Click below to start the OAuth flow</div></div>
    <div class="step"><div class="num">2</div><div class="step-text">Approve the request on the forgo consent page</div></div>
    <div class="step"><div class="num">3</div><div class="step-text">See the tokens returned here</div></div>
    <div style="margin-top: 20px; text-align: center">
      <a class="btn" href="/login">Sign In with forgo</a>
    </div>
  </div>
</div>
</body>
</html>"""


RESULT_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>forgo demo — result</title>
<style>
*, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
:root {{
  --bg: #09090b; --bg-1: #111113; --border: #27272a;
  --fg: #fafafa; --fg-2: #a1a1aa; --fg-3: #71717a;
  --accent: #6d9cff; --success: #22c55e; --danger: #ef4444;
  --mono: 'SF Mono', ui-monospace, monospace;
  --sans: system-ui, -apple-system, sans-serif;
  --radius: 8px;
}}
body {{ font-family: var(--sans); background: var(--bg); color: var(--fg);
       min-height: 100vh; display: flex; justify-content: center; padding: 80px 20px; }}
.app {{ max-width: 520px; width: 100%; }}
h1 {{ font-size: 1.5rem; font-weight: 700; letter-spacing: -0.02em; }}
.sub {{ color: var(--fg-3); font-size: 0.9rem; margin-top: 4px; }}
.card {{ background: var(--bg-1); border: 1px solid var(--border); border-radius: var(--radius);
        padding: 24px; margin-top: 24px; }}
pre {{ background: var(--bg); border: 1px solid var(--border); border-radius: 6px;
      padding: 16px; overflow-x: auto; font-family: var(--mono); font-size: 0.8rem;
      color: var(--fg-2); line-height: 1.6; margin-top: 12px; white-space: pre-wrap;
      word-break: break-all; }}
.label {{ font-size: 0.7rem; letter-spacing: 0.06em;
         color: var(--fg-3); font-weight: 600; margin-bottom: 4px; }}
.ok {{ color: var(--success); }} .err {{ color: var(--danger); }}
a {{ color: var(--accent); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
</style>
</head>
<body>
<div class="app">
  <h1>forgo demo</h1>
  <p class="sub">OAuth 2.0 Authorization Code + PKCE</p>
  <div class="card">
    <p class="{status_class}">{status_msg}</p>
    {token_block}
  </div>
  <p style="margin-top: 16px"><a href="/">&larr; Try again</a></p>
</div>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass  # suppress default access logs

    def do_GET(self):
        if self.path == "/":
            self._html(200, PAGE)
        elif self.path == "/login":
            self._start_flow()
        elif self.path.startswith("/callback"):
            self._handle_callback()
        else:
            self._html(404, "Not found")

    def _html(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode())

    def _start_flow(self):
        state = b64url(os.urandom(16))
        verifier, challenge = gen_pkce()
        _pkce[state] = verifier

        params = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT,
            "scope": SCOPE,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        self.send_response(302)
        self.send_header("Location", f"{AUTH_URL}?{params}")
        self.end_headers()

    def _handle_callback(self):
        qs = urllib.parse.urlparse(self.path).query
        params = urllib.parse.parse_qs(qs)

        error = params.get("error", [None])[0]
        if error:
            self._html(200, RESULT_PAGE.format(
                status_class="err",
                status_msg=f"Authorization failed: {html.escape(error)}",
                token_block="",
            ))
            return

        code = params.get("code", [None])[0]
        state = params.get("state", [None])[0]
        verifier = _pkce.pop(state, None) if state else None

        if not code or not verifier:
            self._html(400, RESULT_PAGE.format(
                status_class="err",
                status_msg="This app doesn't know this sign-in: the page was "
                           "reloaded, or the app restarted since it began.",
                token_block="",
            ))
            return

        # Exchange code for token
        data = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT,
            "client_id": CLIENT_ID,
            "code_verifier": verifier,
        }).encode()

        try:
            req = urllib.request.Request(TOKEN_URL, data=data,
                headers={"Content-Type": "application/x-www-form-urlencoded"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                token_data = json.loads(resp.read())
        except urllib.error.HTTPError as e:
            body = e.read().decode()
            self._html(200, RESULT_PAGE.format(
                status_class="err",
                status_msg=f"Token exchange failed ({e.code})",
                token_block=f'<pre>{html.escape(body)}</pre>',
            ))
            return
        except Exception as e:
            self._html(200, RESULT_PAGE.format(
                status_class="err",
                status_msg=f"Token exchange error: {html.escape(str(e))}",
                token_block="",
            ))
            return

        pretty = json.dumps(token_data, indent=2)

        # Decode JWT payload for display
        jwt_block = ""
        access = token_data.get("access_token", "")
        parts = access.split(".")
        if len(parts) == 3:
            payload = parts[1] + "=" * (4 - len(parts[1]) % 4)
            try:
                decoded = json.loads(base64.urlsafe_b64decode(payload))
                jwt_block = (
                    '<div class="label" style="margin-top: 16px">Decoded Access Token</div>'
                    f'<pre>{html.escape(json.dumps(decoded, indent=2))}</pre>'
                )
            except Exception:
                pass

        # Decode id_token if present
        id_token_block = ""
        id_token = token_data.get("id_token", "")
        if id_token:
            id_parts = id_token.split(".")
            if len(id_parts) == 3:
                id_payload = id_parts[1] + "=" * (4 - len(id_parts[1]) % 4)
                try:
                    id_decoded = json.loads(base64.urlsafe_b64decode(id_payload))
                    id_token_block = (
                        '<div class="label" style="margin-top: 16px">Decoded ID Token</div>'
                        f'<pre>{html.escape(json.dumps(id_decoded, indent=2))}</pre>'
                    )
                except Exception:
                    pass

        self._html(200, RESULT_PAGE.format(
            status_class="ok",
            status_msg="Authorization successful!",
            token_block=(
                f'<div class="label" style="margin-top: 16px">Token Response</div>'
                f'<pre>{html.escape(pretty)}</pre>'
                f'{jwt_block}'
                f'{id_token_block}'
            ),
        ))


if __name__ == "__main__":
    HTTPServer.allow_reuse_address = True
    server = HTTPServer(("127.0.0.1", DEMO_PORT), Handler)
    print(f"Demo app listening on http://localhost:{DEMO_PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
