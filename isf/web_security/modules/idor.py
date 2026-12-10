"""IDOR / broken object-level authorization detection.

Detection only, for authorized testing. Object URLs discovered by the
crawler (plus ids explicitly supplied in the config) are fetched as
the primary account, as a second account when supplied, and without
any cookie. No id enumeration beyond discovered/supplied ids, and
cookie values never appear in evidence.
"""

import re
from urllib.parse import urlsplit, urlunsplit

from ..core.finding import Finding
from ..core.utils import (extract_links, params_of, replace_param,
                          same_host, similarity)

NAME = "idor"
TITLE = "Insecure Direct Object Reference (IDOR)"

MAX_TEMPLATES = 6
MAX_IDS_PER_TEMPLATE = 4

_ID_PARAMS = {"id", "user_id", "userid", "account_id", "account",
              "order_id", "profile_id", "customer_id", "uid"}
_SENSITIVE_FIELDS = (
    "email", "owner", "username", "user_name", "phone", "address",
    "balance", "account_number", "password", "password_hash", "ssn",
    "date_of_birth", "private", "salary", "iban",
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

_REMEDIATION = (
    "Enforce object-level authorization on the server for every "
    "request: verify the authenticated user owns (or may access) the "
    "requested object before returning it, and return 403/404 "
    "otherwise. Do not rely on unguessable ids alone."
)


def _template_and_id(url):
    """Return (template_key, kind, id_value) for id-bearing URLs."""
    parts = urlsplit(url)
    segments = parts.path.split("/")
    for index, segment in enumerate(segments):
        if segment.isdigit():
            template = "/".join(
                "{id}" if i == index else seg
                for i, seg in enumerate(segments))
            return (parts.netloc, template, ""), ("path", index), segment
    for key, value in params_of(url):
        if key.lower() in _ID_PARAMS and value.isdigit():
            return (parts.netloc, parts.path, key.lower()), ("query", key), value
    return None, None, None


def _with_id(url, kind, new_id):
    mode, where = kind
    if mode == "query":
        return replace_param(url, where, str(new_id))
    parts = urlsplit(url)
    segments = parts.path.split("/")
    segments[where] = str(new_id)
    return urlunsplit((parts.scheme, parts.netloc, "/".join(segments),
                       parts.query, ""))


def _discover(ctx):
    urls = []
    seen_urls = set()
    target = getattr(getattr(ctx, "config", None), "target", "") or ""
    for page in getattr(ctx, "pages", []) or []:
        url = getattr(page, "url", "") or ""
        if target and url and not same_host(url, target):
            continue
        if url and url not in seen_urls:
            seen_urls.add(url)
            urls.append(url)
        try:
            for link in extract_links(getattr(page, "body", "") or "", url) or []:
                if target and not same_host(link, target):
                    continue
                if link not in seen_urls:
                    seen_urls.add(link)
                    urls.append(link)
        except Exception:
            continue

    templates = {}
    for url in urls:
        key, kind, id_value = _template_and_id(url)
        if key is None:
            continue
        entry = templates.setdefault(
            key, {"url": url, "kind": kind, "ids": []})
        if id_value not in entry["ids"]:
            entry["ids"].append(id_value)

    supplied = []
    for raw in getattr(ctx.config, "idor_ids", []) or []:
        text = str(raw).strip()
        if text.isdigit() and text not in supplied:
            supplied.append(text)

    scored = []
    for key, entry in templates.items():
        ids = list(entry["ids"])
        for extra in supplied:
            if extra not in ids:
                ids.append(extra)
        entry["ids"] = ids[:MAX_IDS_PER_TEMPLATE]
        path = key[1].lower()
        score = 3
        if "/api" in path:
            score -= 2
        if any(word in path for word in
               ("user", "account", "profile", "order", "customer")):
            score -= 1
        if "safe" in path:
            score += 1  # still tested, just after the likely targets
        scored.append((score, entry))
    scored.sort(key=lambda item: item[0])
    return [entry for _score, entry in scored[:MAX_TEMPLATES]]


def _sensitive_fields(body):
    text = (body or "").lower()
    found = [field for field in _SENSITIVE_FIELDS if field in text]
    if _EMAIL_RE.search(body or "") and "email" not in found:
        found.append("email")
    return found


def _ok(resp):
    return 200 <= (getattr(resp, "status", 0) or 0) < 300


def _check_template(ctx, entry):
    client = ctx.client
    config = ctx.config
    second_cookie = getattr(config, "second_cookie", "") or ""
    primary_cookie = getattr(config, "cookie", "") or ""
    has_second = bool(second_cookie) and second_cookie != primary_cookie

    for id_value in entry["ids"]:
        url = _with_id(entry["url"], entry["kind"], id_value)
        try:
            auth = client.get(url)                       # primary account
            unauth = client.get(url, cookie="", unauthenticated=True)
            second = client.get(url, cookie=second_cookie) if has_second else None
        except Exception:
            continue

        # Reference body: the primary account's view when available,
        # otherwise whichever authenticated view succeeded.
        reference = auth if _ok(auth) else second
        if reference is None or not _ok(reference):
            # Nobody could read it (e.g. 401/403 everywhere): clean.
            if not _ok(unauth):
                continue
            reference = unauth
        fields = _sensitive_fields(reference.body)
        if not fields:
            continue  # no sensitive data: public content, not a finding

        cross_account = False
        unauth_access = False
        sim_second = sim_unauth = None
        if second is not None and _ok(second) and _ok(auth):
            sim_second = similarity(second.body or "", auth.body or "")
            if sim_second >= 0.80 and _sensitive_fields(second.body):
                cross_account = True
        if _ok(unauth):
            sim_unauth = similarity(unauth.body or "", reference.body or "")
            if sim_unauth >= 0.80 and _sensitive_fields(unauth.body):
                unauth_access = True
        if not cross_account and not unauth_access:
            continue  # 401/403 or clearly different body: authorization held

        if cross_account:
            confidence = "confirmed"
            detail = ("a second account received the same object "
                      "(similarity %.2f)" % sim_second)
        else:
            confidence = "likely"
            detail = ("the object was returned without any session "
                      "(similarity %.2f to the authenticated view)"
                      % sim_unauth)
        return Finding(
            module=NAME,
            title="Broken object-level authorization (IDOR)",
            severity="high",
            confidence=confidence,
            url=url,
            parameter="id",
            evidence="Object id %s: %s. Sensitive field(s) present: %s. "
                     "Statuses: primary=%s, second=%s, unauthenticated=%s."
                     % (id_value, detail, ", ".join(sorted(fields)),
                        getattr(auth, "status", 0),
                        getattr(second, "status", "-") if second else "-",
                        getattr(unauth, "status", 0)),
            description="An object belonging to one account can be read "
                        "by another account or without authentication by "
                        "referencing its id directly.",
            remediation=_REMEDIATION,
        )
    return None


def run(ctx):
    findings = []
    try:
        entries = _discover(ctx)
    except Exception:
        return findings
    for entry in entries:
        try:
            finding = _check_template(ctx, entry)
            if finding is not None:
                findings.append(finding)
        except Exception:
            continue
    return findings
