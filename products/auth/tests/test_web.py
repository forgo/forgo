#!/usr/bin/env python3
"""The pages: what they are made of exists, and text in them stays text."""

import importlib
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
WEB = ROOT / "tools/forgo_auth_server/web"
failures = 0


def check(name, ok, detail=""):
    global failures
    failures += not ok
    print(f"  {'PASS' if ok else 'FAIL'} {name}{'' if ok else f': {detail}'}")


UI = ROOT / ".cache/forgo-ui"


def sources():
    embedded = [UI / f for f in (WEB / "ui-modules.txt").read_text().split() if f.endswith(".js")]
    for p in [*(f for f in embedded if f.exists()), *WEB.rglob("*.js"), *WEB.rglob("*.html"), ROOT / "tools/forgo_auth_server/src/main.c"]:
        yield p, p.read_text()


defined, used = set(), {}
for path, text in sources():
    defined |= set(re.findall(r"define\(\s*['\"]([a-z]+-[a-z-]+)['\"]", text))
    if UI not in path.parents:
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        for tag in re.findall(r"(?:<|\bel\(')(forgo-[a-z-]+)[\s>\\']", text):
            used.setdefault(tag, path.name)
missing = {t: f for t, f in used.items() if t not in defined}
check("Every element that the pages use is defined", used and not missing, missing)

# The files of forgo-ui that are embedded are those that the pages load
if UI.is_dir():
    sys.path.insert(0, str(ROOT / "scripts"))
    ui_modules = importlib.import_module("ui-modules")
    modules = ui_modules.modules(UI)
    listed = (WEB / "ui-modules.txt").read_text().split()
    check("ui-modules.txt has what the pages load (make ui-modules)", modules == listed,
          set(modules) ^ set(listed))
    check("... and head.html what every page does",
          ui_modules.HEAD.read_text() == ui_modules.head(UI))
else:
    print("  (forgo-ui isn't fetched: its list isn't tested)")

# Text goes into pages as text. The one piece of HTML that a script makes is the
# QR code, from the server's own values.
unsafe = [f"{p.name}: {line.strip()}" for p in WEB.rglob("*.js") if p.name != "qr.js"
          for line in p.read_text().splitlines()
          if re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write", line) and "QR.toSVG" not in line]
check("No script makes HTML of text", not unsafe, unsafe)
print(f"  Failed: {failures}")
sys.exit(failures > 0)
