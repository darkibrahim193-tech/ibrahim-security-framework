"""Example ISF local plugin: offline text hashing.

Copy this folder to write your own plugin. ``register()`` returns
tool dicts; each ``run(ctx)`` receives the ISF ToolContext and
returns {"rows": [...], "summary": "..."} (or a ToolResult).
This plugin is disabled by default: enable it with
``isf --plugin-enable example-text-hash`` and run it with
``isf --plugin-run text-hash --text hello``.
"""

import hashlib


def _run_text_hash(ctx):
    text = ctx.options.get("text") or ctx.target or ""
    if not text and ctx.interactive:
        text = ctx.ask("[?] Enter text to hash: ", key="text")
    if not text:
        return {"rows": [{"label": "Result",
                          "value": "No text supplied. Use --text."}],
                "summary": "No text supplied."}
    data = str(text).encode("utf-8")
    rows = [
        {"label": "Text length", "value": str(len(str(text)))},
        {"label": "MD5", "value": hashlib.md5(data).hexdigest()},
        {"label": "SHA-1", "value": hashlib.sha1(data).hexdigest()},
        {"label": "SHA-256", "value": hashlib.sha256(data).hexdigest()},
    ]
    return {"rows": rows,
            "summary": "Hashed {} character(s) offline.".format(len(str(text)))}


def register():
    return [{
        "slug": "text-hash",
        "name": "Text Hash (example plugin)",
        "description": "Offline MD5/SHA-1/SHA-256 of supplied text.",
        "run": _run_text_hash,
    }]
