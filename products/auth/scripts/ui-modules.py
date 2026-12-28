#!/usr/bin/env python3
"""Which files of forgo-ui the pages load: what their scripts import, and what
that imports. Writes two files:

    web/ui-modules.txt           all of them, for the Makefile to embed
    web/partials/head.html       those of web/ui.js, which every page has, so that
                                 browsers get them at once and not one after another

    scripts/ui-modules.py DIR_OF_FORGO_UI
"""

import pathlib
import re
import sys

WEB = pathlib.Path(__file__).resolve().parent.parent / "tools/forgo_auth_server/web"


def modules(ui, scripts=None):
    ui = pathlib.Path(ui).resolve()
    found = {ui / "theme/default-theme.css", ui / "theme/tokens.css"}
    scripts = scripts or [p for p in WEB.rglob("*.js") if "vendor" not in p.parts]
    queue = [ui / m for p in scripts
             for m in re.findall(r"['\"]/static/ui/([^'\"]+\.js)['\"]", p.read_text())]
    while queue:
        path = queue.pop()
        if path in found:
            continue
        found.add(path)
        code = re.sub(r"/\*.*?\*/", "", path.read_text(), flags=re.S)
        code = re.sub(r"^\s*//.*$", "", code, flags=re.M)
        for m in re.findall(r"(?:\bfrom|\bimport)\s*\(?\s*['\"](\.[^'\"]+)['\"]", code):
            queue.append((path.parent / m).resolve())
    return sorted(str(p.relative_to(ui)) for p in found)


HEAD = WEB / "partials/head.html"


def head(ui):
    links = "".join(f'<link rel="modulepreload" href="/static/ui/{m}">\n'
                   for m in modules(ui, [WEB / "ui.js"]) if m.endswith(".js"))
    before, rest = HEAD.read_text().split("<!-- make ui-modules -->\n")
    return f"{before}<!-- make ui-modules -->\n{links}<!-- end -->\n" + rest.split("<!-- end -->\n")[1]


if __name__ == "__main__":
    (WEB / "ui-modules.txt").write_text("".join(f"{m}\n" for m in modules(sys.argv[1])))
    HEAD.write_text(head(sys.argv[1]))
