#!/usr/bin/env python3
"""A Docker image: it starts, says its version, and serves a page with all that
the page loads.

    tests/test_image.py IMAGE [VERSION]
"""

import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

image, version = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else ""
failures = 0


def check(name, ok, detail=""):
    global failures
    failures += not ok
    print(f"  {'PASS' if ok else 'FAIL'} {name}{'' if ok else f': {detail}'}")


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True)


def get(url):
    """Status, content type and text. (0, "", why) without an answer."""
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, r.headers.get("content-type", ""), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, "", ""
    except OSError as e:
        return 0, "", str(e)


def loads(url, kind, text):
    """What a page, script or style sheet asks for."""
    if "html" in kind:
        found = re.findall(r"<(?:script|link)[^>]*?(?:src|href)=\"([^\"]+)\"", text)
    elif "javascript" in kind:
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        found = re.findall(r"^\s*(?:import|export)\b[^'\";]*?['\"](\.{0,2}/[^'\"]+)['\"]", text, flags=re.M)
        found += re.findall(r"^\}\s*from\s*['\"](\.{0,2}/[^'\"]+)['\"]", text, flags=re.M)
    elif "css" in kind:
        found = re.findall(r"@import\s+(?:url\()?['\"]?([^'\")]+)", text)
    else:
        found = []
    return {urllib.parse.urljoin(url, f) for f in found}


r = docker("run", "--rm", image, "--version")
said = (r.stdout + r.stderr).strip()
check("It says its version", r.returncode == 0 and version in said, said)

r = docker("run", "--rm", "-d", "-e", "FORGO_AUTH_PORT=9090", "-p", "127.0.0.1::9090", image)
box = r.stdout.strip()
if r.returncode != 0:
    sys.exit(f"  FAIL It starts: {r.stderr}")
try:
    base = "http://" + docker("port", box, "9090").stdout.split()[0]
    end = time.monotonic() + 30
    while get(f"{base}/api/v1/health")[0] != 200 and time.monotonic() < end:
        time.sleep(0.2)
    status, _, text = get(f"{base}/api/v1/health")
    check("It is healthy", status == 200, text)
    r = docker("exec", box, "/forgo-auth", "health")
    check("Its own health check says so too", r.returncode == 0, r.stderr)
    status, _, _ = get(f"{base}/.well-known/oauth-authorization-server")
    check("It says what it is", status == 200, status)

    for page in ("/login", "/admin/"):
        seen, queue, bad = set(), {base + page}, {}
        while queue:
            url = queue.pop()
            seen.add(url)
            status, kind, text = get(url)
            if status != 200 or not text:
                bad[url.removeprefix(base)] = status
            queue |= {u for u in loads(url, kind, text) if u.startswith(base)} - seen
        # A page that asks for nothing would mean that this test sees nothing
        check(f"{page} and the {len(seen) - 1} files it loads", len(seen) > 5 and not bad, bad)
finally:
    docker("stop", "-t", "2", box)
print(f"  Failed: {failures}")
sys.exit(failures > 0)
