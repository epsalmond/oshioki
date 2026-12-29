#!/usr/bin/env python3
"""Export the real approval pages and their formatters as an offline demo."""

import argparse
import base64
from pathlib import Path

HERE = Path(__file__).resolve().parent
WEB = HERE.parent / "server/web"


def export() -> str:
    icon = base64.b64encode((WEB / "assets/icon-192.png").read_bytes()).decode("ascii")
    templates = []
    for page in ("setup", "enroll", "request", "auth", "tool-approval", "uac"):
        html = (WEB / f"{page}.html").read_text()
        main = html[html.index("<main>") : html.index("</main>") + len("</main>")]
        main = main.replace("/assets/icon-192.png?seal=1", f"data:image/png;base64,{icon}")
        templates.append(f'<template id="page-{page}">{main}</template>')
    code, marker, _ = (WEB / "app.js").read_text().partition(
        'if (typeof document !== "undefined" && document.body)'
    )
    if not marker:
        raise ValueError("cannot isolate the page entry point")
    return f"""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>Oshioki browser prototype</title>
<style>
{(WEB / "app.css").read_text()}
#controls {{ text-align: center; padding: 1rem .5rem; font-size: .9rem; border-top: 1px dashed var(--quiet); }}
#controls select {{ font: inherit; padding: .3rem; }}
</style>
<body>
<main></main>
<footer id="controls">Offline prototype · <select aria-label="Scenario">
<option value="inbox">Requests</option><option value="empty">No requests</option>
<option value="setup">First use</option><option value="enroll">Passkey setup</option>
<option value="request">Sudo approval</option><option value="sudoedit">Sudo file edit</option>
<option value="sudoedit-multi">Sudo multi-file edit</option><option value="auth">Sudo authentication</option>
<option value="tool-approval">Tool permission</option>
<option value="uac-signed">Windows UAC (signed)</option>
<option value="uac-unsigned-internet">Windows UAC (unsigned Internet)</option>
<option value="uac-com">Windows UAC (COM elevation)</option>
</select><br>All data and actions are simulated.</footer>
{"".join(templates)}
<script>
{code}
{(HERE / "browser-prototype.js").read_text()}
</script>
</body></html>"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New HTML file to open in a browser")
    args = parser.parse_args()
    with args.output.open("x", encoding="utf-8") as file:
        print(export(), file=file)
