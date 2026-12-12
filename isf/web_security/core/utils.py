"""URL, HTML and text helpers (standard library only)."""

import difflib
import html as html_module
import re
from urllib.parse import parse_qsl, quote_plus, urlencode, urljoin, urlparse, urlunparse

_LINK_RE = re.compile(r"""(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)
_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form\s*>", re.I | re.S)
_FORM_OPEN_RE = re.compile(r"<form\b([^>]*)>", re.I)
_ATTR_RE = re.compile(r"""([\w-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
_INPUT_RE = re.compile(r"<(?:input|textarea|select|button)\b([^>]*)>", re.I)
_SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1\s*>", re.I | re.S)
_TAG_RE = re.compile(r"<[^>]+>")
_SKIP_SCHEMES = ("javascript:", "mailto:", "tel:", "data:", "blob:", "#")


def params_of(url):
    # type: (str) -> List[Tuple[str, str]]
    query = urlparse(url or "").query
    return parse_qsl(query, keep_blank_values=True)


def _rebuild(url, pairs):
    parts = urlparse(url or "")
    return urlunparse(parts._replace(query=urlencode(pairs)))


def replace_param(url, key, value):
    # type: (str, str, str) -> str
    pairs = params_of(url)
    replaced = False
    out = []
    for k, v in pairs:
        if k == key and not replaced:
            out.append((k, value))
            replaced = True
        else:
            out.append((k, v))
    if not replaced:
        out.append((key, value))
    return _rebuild(url, out)


def with_param(url, key, value):
    # type: (str, str, str) -> str
    """Add the parameter, or replace it if it already exists."""
    return replace_param(url, key, value)


def append_param(url, key, suffix):
    # type: (str, str, str) -> str
    """Append ``suffix`` to the parameter's original value."""
    original = ""
    for k, v in params_of(url):
        if k == key:
            original = v
            break
    return replace_param(url, key, original + suffix)


def same_host(a, b):
    # type: (str, str) -> bool
    pa, pb = urlparse(a or ""), urlparse(b or "")
    if not pa.netloc or not pb.netloc:
        return False
    return pa.netloc.lower() == pb.netloc.lower()


_SENSITIVE_KEYS = (
    "password|passwd|pwd|token|access_token|accesstoken|refresh_token|"
    "auth_token|authtoken|session_id|sessionid|session|csrf_token|"
    "csrftoken|csrf|xsrf_token|x-api-key|api_key|apikey|api-key|secret|"
    "client_secret|private_key|authorization|cookie|auth"
)


def redact(text, secrets):
    # type: (str, Optional[List[str]]) -> str
    """Replace every secret (and its URL-encoded form) with [REDACTED].

    Generic credential shapes are also removed even when no explicit
    secret was supplied: cookie pairs, JSON/dict values, sensitive
    query parameters and URL userinfo.
    """
    result = str(text or "")
    for secret in secrets or []:
        secret = str(secret or "")
        if not secret:
            continue
        result = result.replace(secret, "[REDACTED]")
        encoded = quote_plus(secret)
        if encoded != secret:
            result = result.replace(encoded, "[REDACTED]")
    # URL userinfo: scheme://user:pass@host -> scheme://[REDACTED]@host
    result = re.sub(
        r'(?i)(\b[a-z][a-z0-9+.\-]*://)[^/\s@"\'<>]+@',
        r"\1[REDACTED]@",
        result,
    )
    # Bearer tokens before header handling eats only the scheme word.
    result = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._\-~+/=]+",
                    "Bearer [REDACTED]", result)
    # Whole cookie / auth header values (all pairs, to end of line).
    result = re.sub(
        r"(?im)\b(cookie|set-cookie|authorization|proxy-authorization|"
        r'x-api-key|api-key|x-auth-token|x-access-token)\s*:\s*[^\r\n"\']+',
        r"\1: [REDACTED]",
        result,
    )
    # JSON / dict style: "token": "value", 'password': 'value',
    # token: value  (quoted key or bare key, quoted or bare value)
    result = re.sub(
        r"(?i)([\"']?(?:{0})[\"']?\s*:\s*)"
        r"(?:\"[^\"]*\"|'[^']*'|[^\s,;}}\]]+)".format(_SENSITIVE_KEYS),
        r"\1[REDACTED]",
        result,
    )
    # Query parameters: ?auth_token=..&session_id=..&key=.. etc.
    result = re.sub(
        r"(?i)([?&](?:{0}|key)=)[^&\s\"'<>#]+".format(_SENSITIVE_KEYS),
        r"\1[REDACTED]",
        result,
    )
    # key=value pairs (form bodies, cookie pairs, config dumps).
    result = re.sub(
        r"(?i)\b({0})\s*=\s*[^\s&;,\"']+".format(_SENSITIVE_KEYS),
        r"\1=[REDACTED]",
        result,
    )
    return result


def extract_links(html, base):
    # type: (str, str) -> List[str]
    links = []
    seen = set()
    for match in _LINK_RE.finditer(html or ""):
        raw = next((g for g in match.groups() if g is not None), "").strip()
        raw = html_module.unescape(raw)
        if not raw or raw.lower().startswith(_SKIP_SCHEMES):
            continue
        absolute = urljoin(base or "", raw)
        parts = urlparse(absolute)
        if parts.scheme not in ("http", "https"):
            continue
        absolute = urlunparse(parts._replace(fragment=""))
        if absolute not in seen:
            seen.add(absolute)
            links.append(absolute)
    return links


def _attrs(text):
    attrs = {}
    for match in _ATTR_RE.finditer(text or ""):
        value = next((g for g in match.groups()[1:] if g is not None), "")
        attrs[match.group(1).lower()] = html_module.unescape(value)
    return attrs


def extract_forms(html, base):
    # type: (str, str) -> List[dict]
    forms = []
    text = html or ""
    matches = list(_FORM_RE.finditer(text))
    if matches:
        blocks = [(m.group(1), m.group(2), m.group(0)) for m in matches]
    else:
        # Unclosed <form>: treat the rest of the document as its body.
        blocks = []
        for m in _FORM_OPEN_RE.finditer(text):
            blocks.append((m.group(1), text[m.end():], text[m.start():]))
    for attr_text, inner, raw_html in blocks:
        attrs = _attrs(attr_text)
        action = urljoin(base or "", attrs.get("action", "") or (base or ""))
        action = urlunparse(urlparse(action)._replace(fragment=""))
        inputs = []
        for input_match in _INPUT_RE.finditer(inner or ""):
            input_attrs = _attrs(input_match.group(1))
            name = input_attrs.get("name", "").strip()
            if name and name not in inputs:
                inputs.append(name)
        forms.append({
            "action": action,
            "method": (attrs.get("method", "get") or "get").strip().lower(),
            "inputs": inputs,
            "html": raw_html,
        })
    return forms


def strip_tags(html):
    # type: (str) -> str
    text = _SCRIPT_STYLE_RE.sub(" ", html or "")
    text = _TAG_RE.sub(" ", text)
    text = html_module.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def similarity(a, b):
    # type: (str, str) -> float
    a = str(a or "")[:50000]
    b = str(b or "")[:50000]
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a, b).ratio()


# ---------------------------------------------------------------------------
# Blocked / WAF / challenge response recognition.
#
# A response produced by a web application firewall, a bot challenge
# or a rate limiter never reached the application logic under test.
# Evidence taken from such a page (an echoed payload, an error phrase,
# two accounts receiving the same block page) must never be reported
# as a confirmed finding, and coverage accounting treats the request
# as blocked rather than completed. An ordinary application 403/404
# is not a block page: the application answered, which is itself a
# result. Only a blocked *baseline* (the target page itself) or a
# page carrying explicit block/challenge markers counts here.
# ---------------------------------------------------------------------------

_WAF_BODY_MARKERS = (
    "attention required",
    "checking your browser",
    "cf-challenge",
    "challenge-platform",
    "verify you are human",
    "are you a robot",
    "complete the captcha",
    "solve the captcha",
    "request blocked",
    "your request has been blocked",
    "blocked by the web application firewall",
    "web application firewall",
    "mod_security",
    "modsecurity",
    "incapsula incident",
    "sucuri website firewall",
    "access denied - sucuri",
    "this request was blocked",
    "blocked for security reasons",
    "unusual traffic from your computer",
    "automated access to this page is not allowed",
    "complete the security check",
    "denied by waf",
    "waf blocked",
    "blocked by waf",
)

_WAF_HEADER_MARKERS = (
    ("cf-mitigated", "challenge"),
    ("x-sucuri-block", ""),
    ("x-iinfo", ""),  # Imperva/Incapsula incident header
)


def _header_pairs(headers):
    pairs = []
    if not headers:
        return pairs
    if isinstance(headers, dict):
        headers = list(headers.items())
    for item in headers or []:
        try:
            name, value = item
        except (TypeError, ValueError):
            continue
        pairs.append((str(name or "").strip().lower(),
                      str(value or "").strip().lower()))
    return pairs


def waf_block_reason(status, body, headers=None):
    # type: (object, str, object) -> str
    """Why this response is a WAF/challenge/rate-limit block, or ''.

    ``status`` is the HTTP status (0 for a transport failure, which
    is handled by the caller, not here). Body markers are matched on
    a bounded prefix so a large page stays cheap to classify.
    """
    try:
        code = int(status or 0)
    except (TypeError, ValueError):
        code = 0
    if code == 429:
        return "rate limited (HTTP 429)"
    if code == 407:
        return "proxy authentication required (HTTP 407)"
    for name, value in _header_pairs(headers):
        for marker_name, marker_value in _WAF_HEADER_MARKERS:
            if name == marker_name and (
                    not marker_value or marker_value in value):
                return "WAF/challenge header {0}".format(marker_name)
    text = str(body or "")[:20000].lower()
    if text:
        for marker in _WAF_BODY_MARKERS:
            if marker in text:
                return "WAF/challenge page marker {0!r}".format(marker)
    return ""


def response_block_reason(resp):
    # type: (object) -> str
    """Block reason for a Response/Page-like object, or ''."""
    if resp is None:
        return "no response"
    return waf_block_reason(
        getattr(resp, "status", 0), getattr(resp, "body", ""),
        getattr(resp, "headers", None))


def is_blocked_response(resp):
    # type: (object) -> bool
    return bool(response_block_reason(resp))


def is_error_status(status):
    # type: (object) -> bool
    try:
        return int(status or 0) >= 400
    except (TypeError, ValueError):
        return False
