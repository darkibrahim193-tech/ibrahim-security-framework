"""Path traversal detection.

Detection only: harmless traversal variants pointing at a marker file
are tried on file-like parameters. Evidence never stores sensitive file
content; a passwd-style pattern is reported redacted.
"""

import re
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from ..core.finding import Finding

NAME = "traversal"
TITLE = "Path Traversal"

FILE_PARAMS = {
    "file", "filename", "name", "path", "page", "document", "doc",
    "template", "include", "download", "folder", "dir", "filepath",
    "load", "read", "view", "image", "img", "src",
}

# Raw values placed on the wire exactly as written (encoding variants
# must not be re-encoded by a generic parameter replacer).
VARIANTS = [
    "../secret.txt",
    "..%2fsecret.txt",
    "%2e%2e%2fsecret.txt",
    "%252e%252e%252fsecret.txt",
    "..%5csecret.txt",
    "../secret.txt%00.jpg",
    "secret.txt%00.jpg",
]

MARKER = "ISF_TRAVERSAL_MARKER"
PASSWD_RE = re.compile(r"root:x:0:0:")
MAX_PARAMS = 12


def _raw_replace(url, param, raw_value):
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    out = []
    replaced = False
    for key, value in pairs:
        if key == param and not replaced:
            out.append("%s=%s" % (quote(key, safe=""), raw_value))
            replaced = True
        else:
            out.append("%s=%s" % (quote(key, safe=""), quote(value, safe="")))
    if not replaced:
        out.append("%s=%s" % (quote(param, safe=""), raw_value))
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, "&".join(out), "")
    )


def run(ctx):
    findings = []
    seen = set()
    targets = []
    for url, param, _value in ctx.param_urls():
        if param.lower() not in FILE_PARAMS:
            continue
        key = (url, param)
        if key in seen:
            continue
        seen.add(key)
        targets.append((url, param))
        if len(targets) >= MAX_PARAMS:
            break

    for url, param in targets:
        baseline = ctx.client.get(url)
        baseline_body = baseline.body if baseline else ""
        if MARKER in baseline_body or PASSWD_RE.search(baseline_body):
            continue
        for variant in VARIANTS:
            probe_url = _raw_replace(url, param, variant)
            resp = ctx.client.get(probe_url)
            if not resp or resp.status == 0 or not resp.body:
                continue
            if resp.status >= 400:
                continue
            marker_hit = MARKER in resp.body
            passwd_hit = bool(PASSWD_RE.search(resp.body))
            if not marker_hit and not passwd_hit:
                continue
            if marker_hit:
                idx = resp.body.find(MARKER)
                snippet = resp.body[max(0, idx - 40):idx + 80]
                evidence = (
                    "Variant %s returned the traversal marker: %s"
                    % (variant, snippet.replace("\n", " ").strip()[:160])
                )
            else:
                # Never store sensitive file content in evidence.
                evidence = (
                    "Variant %s returned a passwd-file pattern "
                    "(content redacted, not stored)" % variant
                )
            findings.append(
                Finding(
                    module=NAME,
                    title="Path Traversal",
                    severity="high",
                    confidence="confirmed",
                    url=url,
                    parameter=param,
                    evidence=evidence[:300],
                    description=(
                        "Parameter '%s' accepts directory traversal "
                        "sequences and serves files outside the intended "
                        "directory." % param
                    ),
                    remediation=(
                        "Resolve the requested path against a fixed base "
                        "directory, reject any result outside that base, "
                        "and prefer an allow-list of file identifiers "
                        "instead of raw file names."
                    ),
                )
            )
            break  # one finding per parameter
    return findings
