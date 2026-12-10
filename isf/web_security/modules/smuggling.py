"""HTTP request smuggling configuration analysis.

Configuration analysis only: this module NEVER sends ambiguous
Content-Length + Transfer-Encoding requests and never attempts any
desynchronization. It reads signals from normal responses (proxy/CDN
chain headers, server banners, keep-alive, chunked encoding, OPTIONS)
and reports them as configuration signals for manual review.
"""

from ..core.finding import Finding

NAME = "smuggling"
TITLE = "HTTP Request Smuggling (Configuration Analysis)"

PROXY_HEADERS = [
    "via", "x-cache", "x-cache-status", "cf-cache-status",
    "x-served-by", "x-proxy-cache", "age", "x-forwarded-server",
    "x-amz-cf-id", "x-azure-ref", "fly-request-id",
]


def _headers_of(obj):
    """Normalize headers (list of pairs or dict) to {lower_name: [values]}."""
    result = {}
    headers = getattr(obj, "headers", None) or []
    if isinstance(headers, dict):
        items = list(headers.items())
    else:
        items = list(headers)
    for item in items:
        try:
            key, value = item[0], item[1]
        except (TypeError, IndexError):
            continue
        result.setdefault(str(key).lower(), []).append(str(value))
    return result


def run(ctx):
    findings = []
    target = ctx.config.target
    signals = []
    evidence_parts = []

    pages = list(getattr(ctx, "pages", []) or [])
    target_page = None
    try:
        target_page = ctx.target_page()
    except Exception:
        target_page = None
    if target_page is not None and target_page not in pages:
        pages.insert(0, target_page)

    proxy_seen = {}
    server_banners = set()
    transfer_encoding = set()
    keep_alive = False

    for page in pages:
        headers = _headers_of(page)
        for name in PROXY_HEADERS:
            for value in headers.get(name, []):
                proxy_seen.setdefault(name, value)
        for value in headers.get("server", []):
            if value.strip():
                server_banners.add(value.strip())
        for value in headers.get("transfer-encoding", []):
            if value.strip():
                transfer_encoding.add(value.strip())
        for value in headers.get("connection", []):
            if "keep-alive" in value.lower():
                keep_alive = True
        for value in headers.get("keep-alive", []):
            if value.strip():
                keep_alive = True

    # One normal OPTIONS request for Allow / header signals.
    options_allow = ""
    try:
        resp = ctx.client.request("OPTIONS", target)
    except Exception:
        resp = None
    if resp is not None and getattr(resp, "status", 0):
        headers = _headers_of(resp)
        options_allow = ", ".join(headers.get("allow", []))
        for name in PROXY_HEADERS:
            for value in headers.get(name, []):
                proxy_seen.setdefault(name, value)
        for value in headers.get("server", []):
            if value.strip():
                server_banners.add(value.strip())
        for value in headers.get("transfer-encoding", []):
            if value.strip():
                transfer_encoding.add(value.strip())
        for value in headers.get("connection", []):
            if "keep-alive" in value.lower():
                keep_alive = True

    if proxy_seen:
        signals.append("proxy/CDN chain")
        evidence_parts.append(
            "Proxy/CDN headers: "
            + "; ".join(
                "%s: %s" % (k, v[:80]) for k, v in sorted(proxy_seen.items())
            )
        )
    if len(server_banners) > 1:
        signals.append("multiple server banners")
        evidence_parts.append(
            "Multiple Server banners: " + ", ".join(sorted(server_banners))
        )
    elif server_banners and proxy_seen:
        signals.append("front-end/back-end banner combination")
        evidence_parts.append(
            "Server banner behind proxy chain: "
            + ", ".join(sorted(server_banners))
        )
    if transfer_encoding:
        signals.append("chunked transfer encoding")
        evidence_parts.append(
            "Transfer-Encoding on normal response: "
            + ", ".join(sorted(transfer_encoding))
        )
    if keep_alive and proxy_seen:
        signals.append("keep-alive through proxy chain")
        evidence_parts.append("Connection: keep-alive through the proxy chain")
    if options_allow:
        evidence_parts.append("OPTIONS Allow: " + options_allow[:120])

    if not signals:
        return findings

    # Confidence is capped: configuration signals can never confirm
    # smuggling on their own.
    confidence = "likely" if len(signals) >= 3 else "possible"
    findings.append(
        Finding(
            module=NAME,
            title="Request Smuggling Configuration Signal",
            severity="low",
            confidence=confidence,
            url=target,
            parameter="",
            evidence="; ".join(evidence_parts)[:400],
            description=(
                "Configuration signal only: the deployment shows %s. "
                "Front-end/back-end request parsing differences are the "
                "classic precondition for HTTP request smuggling, so "
                "this configuration deserves a manual review. No "
                "ambiguous Content-Length/Transfer-Encoding request was "
                "sent by this check." % ", ".join(signals)
            ),
            remediation=(
                "Ensure the front-end and back-end agree on request "
                "length handling: reject requests carrying both "
                "Content-Length and Transfer-Encoding, normalize "
                "obfuscated Transfer-Encoding headers, and keep proxy "
                "and origin HTTP parsing consistent (prefer HTTP/2 "
                "end to end where possible)."
            ),
        )
    )
    return findings
