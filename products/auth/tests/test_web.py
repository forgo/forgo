#!/usr/bin/env python3
"""The pages: what they are made of exists, and text in them stays text."""

import importlib
import pathlib
import re
import shutil
import subprocess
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
        if ".old." not in p.name:
            yield p, p.read_text()


defined, used = set(), {}
for path, text in sources():
    defined |= set(re.findall(r"define\(\s*['\"]([a-z]+-[a-z-]+)['\"]", text))
    if "vendor" not in path.parts:
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        for tag in re.findall(r"<([a-z]+-[a-z-]+)[\s>\\]", text):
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

EVIL = """a" data-x='1' <b> & 0"""
SAFE = "a&quot; data-x=&#39;1&#39; &lt;b&gt; &amp; 0"
# What the copy of forgo-ui needs of a page
PAGE = """globalThis.document = {createElement: () => ({
  set textContent(t) { this.t = t; },
  get innerHTML() { return this.t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }})};"""
# As a module, whatever Node's version makes of a .js file without package.json
MODULE = ("({ esc } = await import('data:text/javascript;base64,' + Buffer.from("
          "await (await import('node:fs/promises')).readFile(new URL(f))).toString('base64')))")
if shutil.which("node"):
    for name, load in (("shared/escape.js", MODULE),
                       ("vendor/forgo-ui/src/shared/escape.js", MODULE),
                       ("utils.js", "esc = new Function(await (await import('node:fs/promises'))"
                                    ".readFile(new URL(f), 'utf8') + ';return esc')()")):
        code = (f"{PAGE} let esc; const f = {(WEB / name).as_uri()!r}; {load};"
                f"console.log(JSON.stringify([esc({EVIL!r}), esc(0), esc(null), esc(undefined)]))")
        r = subprocess.run(["node", "--input-type=module", "-e", code], capture_output=True, text=True)
        want = f'["{SAFE}","0","",""]'
        check(f"{name} escapes quotes too", r.stdout.strip() == want, r.stdout + r.stderr[-300:])
else:
    print("  (no node: escaping isn't tested)")
print(f"  Failed: {failures}")
sys.exit(failures > 0)
