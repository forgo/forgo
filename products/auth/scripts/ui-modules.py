#!/usr/bin/env python3
"""The files of forgo-ui that the pages load, one a line, for the Makefile to
embed: what web/ui.js imports, and what that imports.

    scripts/ui-modules.py DIR_OF_FORGO_UI
"""

import pathlib
import re
import sys

WEB = pathlib.Path(__file__).resolve().parent.parent / "tools/forgo_auth_server/web"


def modules(ui):
    ui = pathlib.Path(ui).resolve()
    found = {ui / "theme/default-theme.css", ui / "theme/tokens.css"}
    queue = [ui / m for p in WEB.rglob("*.js") if "vendor" not in p.parts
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


if __name__ == "__main__":
    print("\n".join(modules(sys.argv[1])))
