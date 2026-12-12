"""Advanced Information Gathering category (tools 52-60).

Nine deeper information-gathering tools in their own menu category:
SpiderFoot integration, subdomain discovery, DNS enumeration, WHOIS
intelligence, IP intelligence, email intelligence, SSL certificate
discovery, a unified OSINT report and JSON/HTML export.

Detection and reporting only, authorized testing only: every tool
that contacts a network target carries the shared ISF authorization
gate (SpiderFoot run mode is gated inside the tool because its
import mode is a local file read). Fixed-host lookups (crt.sh,
Gravatar, IP providers) go through the core ``safe_fetch`` SSRF
guard, DNS names are scope-checked before the resolver is touched,
and report export reuses the core report engine (escaping +
redaction). No result is ever faked: a source that fails is named
in the output with its real status.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import quote

import requests

try:
    import dns.exception
    import dns.query
    import dns.resolver
except ImportError:  # dnspython is optional at runtime
    dns = None

from isf.core.dns_engine import (
    normalize_status as _normalize_dns_status,
    overall_status as _dns_overall_status,
    query_dns as _query_dns,
    reverse_name as _reverse_name,
)
from isf.core.evidence import redact_text
from isf.core.report import ToolResult, make_finding, render_html, render_json
from isf.core.utils import (
    SSRFBlockedError,
    describe_fetch_error,
    enforce_scope_host,
    escape_markup,
    get_session,
    ip_api_lookup_detailed,
    is_public_ip,
    normalize_domain,
    resolve_and_validate_host,
    resolve_hostname,
    safe_fetch,
    validate_domain,
    validate_host,
)
from isf.plugins import Plugin, ToolContext
from isf.plugins.network import parse_dmarc_record, parse_spf_record
from isf.plugins.new_tools import parse_whois, whois_lookup
from isf.plugins.web import (
    SUBDOMAIN_WORDS,
    _cert_date_status,
    _legacy_tls_probe,
    _match_hostname,
    _parse_cert_dates,
    _pinned_tls_connect as _shared_pinned_tls_connect,
    _query_crtsh,
    _san_dns_names,
    analyze_cipher,
    fetch_tls_certificate,
    parse_certificate_der,
    parse_tls_target,
)

CATEGORY = "Advanced Information Gathering"

MAX_IMPORT_BYTES = 10 * 1024 * 1024
MAX_EXPORT_INPUT_BYTES = 10 * 1024 * 1024
MAX_ROWS = 5000
MAX_SUBDOMAIN_CANDIDATES = 400


def _fail(ctx: ToolContext, message: str) -> None:
    ctx.console.print("[red][!] {}[/red]".format(escape_markup(message)))
    return None


def _domain_target(ctx: ToolContext, prompt: str) -> Optional[str]:
    raw = ctx.target or ctx.ask(prompt, key="target")
    try:
        return validate_domain(raw or "")
    except ValueError as exc:
        return _fail(ctx, str(exc))


def _clean_text(value, limit: int = 500) -> str:
    text = redact_text(str(value if value is not None else ""))
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", text).strip()
    return text[:limit]


# ---------------------------------------------------------------------------
# Shared DNS seam (mocked in tests; scope-checked before the resolver)
# ---------------------------------------------------------------------------

class _DnsQueryResult(tuple):
    """``(values, status)`` plus the engine metadata for that call.

    Metadata travels with the result object instead of a module
    global, so concurrent runs can never read each other's query
    metadata and nothing is retained after the call.
    """

    def __new__(cls, values, status, meta=None):
        self = super().__new__(cls, (values, status))
        self.meta = meta
        return self


def _dns_query(name: str, rtype: str, timeout: float = 5.0):
    """One DNS query; returns ``(values, status)`` and never raises
    for ordinary DNS outcomes.

    ``status`` is ``ok``, ``no-data`` or ``nxdomain`` when the query
    was answered, ``scope-blocked`` when the declared scope refuses
    the name (checked before the resolver is touched), or
    ``error: TIMEOUT`` / ``error: SERVFAIL`` / ``error: REFUSED`` /
    ``error: NETWORK_ERROR`` / ``error: UNKNOWN`` for a classified
    failure. Queries run through the shared DNS engine: system
    nameservers first, public fallback resolvers next, per-attempt
    timeouts inside the budget, limited retry, TCP 53 fallback.
    The returned tuple carries ``.meta`` (engine metadata) for
    callers that report it; nothing is stored in a global.
    """
    try:
        enforce_scope_host(name)
    except SSRFBlockedError:
        return _DnsQueryResult([], "scope-blocked")
    if dns is None:
        return _DnsQueryResult([], "error: UNKNOWN")
    result = _query_dns(name, rtype, timeout=max(1.0, float(timeout)))
    return _DnsQueryResult(list(result.values),
                           result.legacy_status(), result.to_dict())


def _dns_meta(name, rtype, values, status, meta=None):
    """Report metadata for one query (real engine data when present)."""
    if meta is not None:
        return meta
    return {"name": name, "query_type": rtype,
            "status": _normalize_dns_status(status),
            "values": list(values), "resolver": "",
            "response_ms": 0.0, "attempts": 0, "retries": 0,
            "transport": "udp", "error": ""}


def _query_with_meta(name, rtype, timeout):
    """_dns_query plus its metadata dict, passed explicitly."""
    result = _dns_query(name, rtype, timeout=timeout)
    values, status = result
    return values, status, _dns_meta(
        name, rtype, values, status, getattr(result, "meta", None))


def _crtsh_names(ctx: ToolContext, domain: str):
    """crt.sh names for a domain via the fixed-host safe fetch."""
    session = get_session(timeout=ctx.timeout)
    return _query_crtsh(
        session, domain, ctx.timeout,
        bool(ctx.options.get("allow_private", False)))


# ---------------------------------------------------------------------------
# 53 - Subdomain Discovery
# ---------------------------------------------------------------------------

EXTRA_SUBDOMAIN_WORDS = [
    "auth", "sso", "api2", "v1", "v2", "gateway", "proxy", "remote2",
    "mail3", "mx", "mx1", "mx2", "ns3", "ns4", "dns", "dns1", "dns2",
    "ftp2", "sftp", "ssh", "rdp", "owa", "autodiscover", "lyncdiscover",
    "sip", "voip", "chat", "meet", "video", "files", "file", "download",
    "downloads", "upload", "uploads", "media", "assets", "img", "video2",
    "news", "store", "pay", "payment", "billing", "crm", "erp", "hr",
    "jira", "confluence", "wiki", "kb", "status", "monitor", "grafana",
    "kibana", "elastic", "search", "solr", "redis", "mongo", "mysql",
    "postgres", "backup", "backups", "archive", "old", "new", "prod",
    "production", "stage", "qa", "uat", "preprod", "sandbox", "lab",
    "labs", "research", "data", "analytics", "metrics", "logs", "siem",
    "waf", "ids", "ips", "siem2", "soc", "noc", "help", "helpdesk",
    "ticket", "tickets", "careers", "jobs", "partners", "vendor",
    "vendors", "customer", "customers", "client", "clients", "account",
    "accounts", "my", "home", "main", "root", "web2", "www2", "www3",
]

#: CNAME suffixes of hosted services where a dangling record is a
#: classic subdomain-takeover candidate signal (candidate only:
#: the record is reported for the owner to verify, never claimed).
TAKEOVER_CNAME_SUFFIXES = {
    "github.io": "GitHub Pages",
    "herokuapp.com": "Heroku",
    "s3.amazonaws.com": "Amazon S3",
    "s3-website": "Amazon S3 website",
    "azurewebsites.net": "Azure Websites",
    "cloudapp.net": "Azure CloudApp",
    "cloudfront.net": "Amazon CloudFront",
    "fastly.net": "Fastly",
    "ghost.io": "Ghost",
    "surge.sh": "Surge",
    "bitbucket.io": "Bitbucket",
    "pantheonsite.io": "Pantheon",
    "wpengine.com": "WP Engine",
    "myshopify.com": "Shopify",
    "zendesk.com": "Zendesk",
    "freshdesk.com": "Freshdesk",
    "helpscoutdocs.com": "Help Scout",
    "readme.io": "ReadMe",
    "gitbook.io": "GitBook",
    "netlify.app": "Netlify",
    "vercel.app": "Vercel",
    "firebaseapp.com": "Firebase",
    "web.app": "Firebase",
    "appspot.com": "Google App Engine",
    "trafficmanager.net": "Azure Traffic Manager",
    "blob.core.windows.net": "Azure Blob",
    "unbouncepages.com": "Unbounce",
    "campaign-archive.com": "Mailchimp",
    "desk.com": "Desk",
    "uservoice.com": "UserVoice",
    "statuspage.io": "Statuspage",
    "tictail.com": "Tictail",
    "bigcartel.com": "Big Cartel",
    "squarespace.com": "Squarespace",
    "launchrock.com": "LaunchRock",
    "bitbucket.org": "Bitbucket",
}


def takeover_signal(cname: str) -> str:
    """Hosted-service name when a CNAME matches a dangling pattern."""
    host = (cname or "").strip().lower().rstrip(".")
    labels = host.split(".")
    for suffix, service in TAKEOVER_CNAME_SUFFIXES.items():
        if host == suffix or host.endswith("." + suffix):
            return service
        # Dotless patterns (s3-website) must match a whole label
        # or a label prefix at a hyphen boundary — never a bare
        # substring, so notgithub.io / github.io.evil.example
        # cannot produce a takeover signal.
        if "." not in suffix and any(
                label == suffix or label.startswith(suffix + "-")
                for label in labels):
            return service
    return ""


def run_subdomain_discovery(ctx: ToolContext) -> Optional[ToolResult]:
    """[53] Subdomains from crt.sh + an extended wordlist, validated
    against A/AAAA/CNAME, with wildcard detection and takeover
    candidate signals."""
    domain = _domain_target(
        ctx, "\n[?] Enter domain (e.g. example.com): ")
    if domain is None:
        return None
    if not ctx.require_authorization(domain):
        return None
    crt_names, crt_status, crt_detail = _crtsh_names(ctx, domain)
    crt_set = set(crt_names[:MAX_SUBDOMAIN_CANDIDATES])
    words = list(dict.fromkeys(SUBDOMAIN_WORDS + EXTRA_SUBDOMAIN_WORDS))
    wordlist_path = ctx.options.get("wordlist")
    if wordlist_path:
        try:
            lines = Path(str(wordlist_path)).read_text(
                encoding="utf-8", errors="ignore").splitlines()
        except OSError as exc:
            return _fail(ctx, "Could not read wordlist: {}".format(exc))
        custom = [w.strip().lower() for w in lines
                  if w.strip() and not w.startswith("#")]
        custom = [w for w in custom
                  if re.match(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", w)]
        if custom:
            words = custom[:1000]
    word_hosts = {"{}.{}".format(w, domain) for w in words}
    candidates = sorted(crt_set | word_hosts)[:MAX_SUBDOMAIN_CANDIDATES + len(words)]

    # Wildcard detection: a random name that resolves means the
    # zone answers everything; hits on only those addresses are
    # excluded instead of reported as discovered hosts. A probe
    # that times out proves nothing either way and is reported as
    # not checked, never as "no wildcard".
    wildcard_ips: set = set()
    wildcard_status = "SUCCESS"
    for _ in range(2):
        probe = "isf-wildcard-{}.{}".format(
            secrets.token_hex(4), domain)
        values, probe_status = _dns_query(probe, "A", timeout=ctx.timeout)
        wildcard_ips.update(values)
        normalized = _normalize_dns_status(probe_status)
        if normalized not in ("SUCCESS", "NO_DATA", "NXDOMAIN"):
            wildcard_status = normalized

    answered = ("SUCCESS", "NO_DATA", "NXDOMAIN")

    def _check(host):
        a, a_status = _dns_query(host, "A", timeout=ctx.timeout)
        aaaa, aaaa_status = _dns_query(host, "AAAA", timeout=ctx.timeout)
        cname, cname_status = _dns_query(
            host, "CNAME", timeout=ctx.timeout)
        return (host, a, aaaa, cname,
                _normalize_dns_status(a_status),
                _normalize_dns_status(aaaa_status),
                _normalize_dns_status(cname_status))

    rows = []
    findings = []
    wildcard_excluded = 0
    scope_blocked = 0
    unresolved = 0
    not_checked = 0
    with ThreadPoolExecutor(
            max_workers=max(1, min(ctx.threads, 20))) as pool:
        results = list(pool.map(_check, candidates))
    for (host, a, aaaa, cname, a_status, aaaa_status,
         cname_status) in sorted(results):
        if "SCOPE_BLOCKED" in (a_status, aaaa_status, cname_status):
            scope_blocked += 1
            continue
        live_a = [ip for ip in a if ip not in wildcard_ips]
        live_aaaa = [ip for ip in aaaa if ip not in wildcard_ips]
        sources = []
        if host in crt_set:
            sources.append("crt.sh")
        if host in word_hosts:
            sources.append("wordlist")
        if (a or aaaa) and not live_a and not live_aaaa and not cname:
            wildcard_excluded += 1
            continue
        # A timeout / SERVFAIL / network error is inconclusive: the
        # name is "not checked", never "does not resolve".
        failed = [st for st in (a_status, aaaa_status, cname_status)
                  if st not in answered]
        signal = ""
        service = takeover_signal(cname[0]) if cname else ""
        if service:
            target_a, target_a_raw = _dns_query(
                cname[0], "A", timeout=ctx.timeout)
            target_aaaa, target_aaaa_raw = _dns_query(
                cname[0], "AAAA", timeout=ctx.timeout)
            target_statuses = (
                _normalize_dns_status(target_a_raw),
                _normalize_dns_status(target_aaaa_raw))
            # Takeover candidate only on confirmed evidence: a real
            # CNAME, the name itself answered with no live address,
            # and the target answered (NXDOMAIN / NO_DATA) with no
            # address. Any timeout/error makes it inconclusive.
            confirmed_dangling = (
                not live_a and not live_aaaa and not failed
                and not target_a and not target_aaaa
                and all(st in ("NO_DATA", "NXDOMAIN")
                        for st in target_statuses))
            if confirmed_dangling:
                signal = "takeover candidate ({})".format(service)
                findings.append(make_finding(
                    "Subdomain takeover candidate: {}".format(host),
                    severity="medium", confidence=40,
                    evidence="{} has a CNAME to {} ({}) and both the "
                             "name and the CNAME target answered "
                             "with no A/AAAA records (target: {})."
                             .format(host, cname[0], service,
                                     "/".join(target_statuses)),
                    remediation="Verify the hosted service still "
                                "belongs to you; remove the DNS "
                                "record if the service is gone.",
                    status="potential_candidate", subdomain=host))
            elif live_a or live_aaaa or target_a or target_aaaa:
                signal = "hosted service ({})".format(service)
            else:
                inconclusive = failed or [
                    st for st in target_statuses if st not in answered]
                signal = ("hosted service ({}) - not checked ({})"
                          .format(service,
                                  inconclusive[0] if inconclusive
                                  else "UNKNOWN"))
        if not live_a and not live_aaaa and not cname:
            if failed:
                not_checked += 1
                if host not in crt_set:
                    continue
                state = "Discovered (not checked: {})".format(failed[0])
            else:
                unresolved += 1
                if host not in crt_set:
                    continue
                state = "Discovered (does not resolve)"
        elif failed and not live_a and not live_aaaa:
            # CNAME known, addresses inconclusive.
            not_checked += 1
            state = "Discovered (not checked: {})".format(failed[0])
        else:
            state = "DNS Resolved"
        rows.append({
            "subdomain": host,
            "source": " + ".join(sources) or "unknown",
            "state": state,
            "a": ", ".join(live_a) or "-",
            "aaaa": ", ".join(live_aaaa) or "-",
            "cname": ", ".join(cname) or "-",
            "signal": signal or "-",
            "dns_status": (a_status if not failed else failed[0]),
        })
    if wildcard_ips:
        findings.append(make_finding(
            "Wildcard DNS on {}".format(domain), severity="info",
            confidence=90,
            evidence="Random names resolve to {}.".format(
                ", ".join(sorted(wildcard_ips))),
            remediation="Confirm wildcard DNS is intended; it can "
                        "mask dangling records.",
            status="informational"))
    summary = (
        "Subdomain discovery for {}: {} host(s) reported from {} "
        "candidate(s) (crt.sh: {}; wordlist: {} word(s)); {} did "
        "not resolve, {} not checked, {} excluded as wildcard DNS, "
        "{} outside the declared scope.".format(
            domain, len(rows), len(candidates), crt_detail,
            len(words), unresolved, not_checked, wildcard_excluded,
            scope_blocked))
    return ToolResult(
        "subdomain-discovery", "Subdomain Discovery", domain, rows,
        summary,
        {"crt.sh": {"status": crt_status, "detail": crt_detail,
                    "names": len(crt_names)},
         "wordlist_words": len(words),
         "wildcard": sorted(wildcard_ips),
         "wildcard_status": wildcard_status,
         "not_checked": not_checked,
         "unresolved": unresolved,
         "scope_blocked": scope_blocked},
        findings)

# ---------------------------------------------------------------------------
# 54 - DNS Enumeration
# ---------------------------------------------------------------------------

DNS_ENUM_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA")
SRV_NAMES = ("_sip._tcp", "_xmpp-client._tcp", "_imaps._tcp",
             "_submission._tcp", "_autodiscover._tcp", "_ldap._tcp",
             "_kerberos._tcp", "_caldav._tcp", "_carddav._tcp")
DKIM_SELECTORS = ("default", "google", "selector1", "selector2",
                  "k1", "k2", "mail", "dkim", "s1", "s2", "smtp",
                  "mandrill", "sendgrid", "mailjet", "zoho", "protonmail")


def parse_caa_record(values):
    """Parse CAA values into issue/issuewild/iodef lists (pure)."""
    parsed = {"issue": [], "issuewild": [], "iodef": []}
    for value in values or []:
        match = re.match(
            r'^\s*\d+\s+(issuewild|issue|iodef)\s+"?([^"]*)"?\s*$',
            str(value), re.IGNORECASE)
        if match:
            parsed[match.group(1).lower()].append(match.group(2).strip())
    return parsed


def parse_dkim_record(values):
    """Parse DKIM TXT values; returns dict or None (pure)."""
    for value in values or []:
        text = str(value).strip()
        if "v=dkim1" not in text.lower() and "p=" not in text:
            continue
        tags = {}
        for part in text.split(";"):
            if "=" in part:
                key, val = part.split("=", 1)
                tags[key.strip().lower()] = val.strip()
        public_key = tags.get("p", "")
        return {
            "present": True,
            "key_type": tags.get("k", "rsa"),
            # Revoked means an explicitly empty p= tag. A record
            # with no p= tag at all is malformed/incomplete, which
            # is a different state and must not be called revoked.
            "key_present": "p" in tags,
            "revoked": "p" in tags and public_key == "",
            "testing": "y" in tags.get("t", "").split(":"),
            "key_length_chars": len(public_key),
        }
    return None


def _axfr_check(domain: str, ns_hosts, timeout: float = 5.0):
    """Zone-transfer check against the target's own NS only.

    Detection only: one AXFR request per nameserver (max 3),
    records counted with a cap, nothing else is done with them.
    Returns a list of ``{ns, status, records}`` dicts.
    """
    results = []
    for ns in list(ns_hosts or [])[:3]:
        ns = str(ns).strip().rstrip(".").lower()
        if dns is None:
            results.append({"ns": ns, "status": "unavailable "
                            "(dnspython not installed)", "records": 0})
            continue
        try:
            _host, ips = resolve_and_validate_host(ns, timeout=timeout)
        except Exception as exc:
            results.append({"ns": ns,
                            "status": "not checked ({})".format(
                                type(exc).__name__),
                            "records": 0})
            continue
        status, count = "refused", 0
        for ip in ips:
            try:
                zone = dns.query.xfr(
                    ip, domain, timeout=timeout,
                    lifetime=max(timeout, 5.0))
                for message in zone:
                    count += len(getattr(message, "answer", []) or [])
                    if count > 500:
                        break
                # A completed transfer that returned zero records
                # proves nothing (empty/truncated answer): only a
                # transfer that actually returned records is
                # confirmed allowed.
                status = "allowed" if count > 0 else (
                    "inconclusive (transfer returned 0 records)")
                break
            except Exception as exc:
                name = type(exc).__name__
                if name in ("Timeout", "LifetimeTimeout") or \
                        isinstance(exc, OSError):
                    status = "not checked ({})".format(name)
                else:
                    status = "refused ({})".format(name)
        results.append({"ns": ns, "status": status,
                        "records": min(count, 501)})
    return results


def run_dns_enum(ctx: ToolContext) -> Optional[ToolResult]:
    """[54] Full DNS enumeration: record types, SPF/DMARC/DKIM,
    CAA, common SRV names and an AXFR check on the zone's own NS.

    A query that fails (timeout, SERVFAIL, refused, network error)
    is reported as "not checked (STATUS)" — never as a missing
    record — and the overall status is PARTIAL when some queries
    answered and others did not.
    """
    domain = _domain_target(
        ctx, "\n[?] Enter domain (e.g. example.com): ")
    if domain is None:
        return None
    if not ctx.require_authorization(domain):
        return None
    rows = []
    findings = []
    records = {}
    statuses = {}
    queries = []
    answered = ("SUCCESS", "NO_DATA", "NXDOMAIN")
    for rtype in DNS_ENUM_TYPES:
        values, status, meta = _query_with_meta(
            domain, rtype, ctx.timeout)
        queries.append(meta)
        records[rtype] = values
        statuses[rtype] = _normalize_dns_status(status)
        if values:
            for value in values[:50]:
                rows.append({"label": rtype, "value": _clean_text(value)})
        elif statuses[rtype] in answered:
            rows.append({"label": rtype, "value": statuses[rtype]})
        else:
            rows.append({"label": rtype,
                         "value": "not checked ({})".format(statuses[rtype])})
    # PTR for the addresses the domain itself resolved to.
    for ip in (records.get("A", []) + records.get("AAAA", []))[:3]:
        ptr_name = _reverse_name(ip)
        if not ptr_name:
            continue
        values, status, meta = _query_with_meta(
            ptr_name, "PTR", ctx.timeout)
        queries.append(meta)
        normalized = _normalize_dns_status(status)
        if values:
            for value in values[:10]:
                rows.append({"label": "PTR {}".format(ip),
                             "value": _clean_text(value)})
        elif normalized in answered:
            rows.append({"label": "PTR {}".format(ip), "value": normalized})
        else:
            rows.append({"label": "PTR {}".format(ip),
                         "value": "not checked ({})".format(normalized)})
    # SRV: apex plus common service names.
    srv_found = 0
    srv_failed = []
    for name in [domain] + ["{}.{}".format(s, domain) for s in SRV_NAMES]:
        values, status, meta = _query_with_meta(name, "SRV", ctx.timeout)
        queries.append(meta)
        normalized = _normalize_dns_status(status)
        if normalized not in answered:
            srv_failed.append(normalized)
        for value in values[:10]:
            srv_found += 1
            rows.append({"label": "SRV {}".format(name),
                         "value": _clean_text(value)})
    if not srv_found:
        if srv_failed:
            rows.append({"label": "SRV",
                         "value": "not checked ({})".format(srv_failed[0])})
        else:
            rows.append({"label": "SRV",
                         "value": "no-data (common names checked)"})
    # SPF / DMARC / DKIM / CAA analysis.
    spf = parse_spf_record(records.get("TXT", []))
    txt_checked = statuses.get("TXT") in answered
    rows.append({"label": "SPF", "value": "{} - {}".format(
        spf["spf"], spf["detail"]) if txt_checked else
        "not checked ({})".format(statuses.get("TXT"))})
    if spf.get("verdict") and txt_checked:
        rows.append({"label": "SPF policy", "value": spf["verdict"]})
    if txt_checked and spf["spf"] == "missing":
        findings.append(make_finding(
            "No SPF record for {}".format(domain), severity="low",
            confidence=90, evidence="No v=spf1 TXT record found.",
            remediation="First verify every legitimate sender for "
                        "the domain, then publish an SPF record "
                        "listing exactly those servers.",
            status="configuration"))
    elif txt_checked and spf.get("ending") == "+all":
        findings.append(make_finding(
            "SPF +all allows any sender for {}".format(domain),
            severity="high", confidence=95,
            evidence=spf["detail"],
            remediation="First verify every legitimate sender is "
                        "listed and passing; only then replace +all "
                        "with -all (keep ~all while verifying).",
            status="configuration"))
    elif txt_checked and spf.get("ending") == "~all":
        findings.append(make_finding(
            "SPF ~all (softfail) for {}".format(domain),
            severity="info", confidence=90, evidence=spf["detail"],
            remediation="Consider -all only after verifying every "
                        "legitimate sender is listed and passing; "
                        "keep ~all until that check is complete.",
            status="configuration"))
    dmarc_values, dmarc_raw_status, dmarc_meta = _query_with_meta(
        "_dmarc." + domain, "TXT", ctx.timeout)
    queries.append(dmarc_meta)
    dmarc_status = _normalize_dns_status(dmarc_raw_status)
    dmarc_checked = dmarc_status in answered
    dmarc = parse_dmarc_record(dmarc_values)
    if dmarc_checked:
        rows.append({"label": "DMARC", "value": "{} - {}".format(
            dmarc["dmarc"], dmarc["detail"])})
        if dmarc.get("policy"):
            rows.append({"label": "DMARC policy",
                         "value": "p={} pct={}".format(
                             dmarc["policy"], dmarc.get("pct", "100"))})
    else:
        rows.append({"label": "DMARC",
                     "value": "not checked ({})".format(dmarc_status)})
    if dmarc_checked and dmarc["dmarc"] == "missing":
        findings.append(make_finding(
            "No DMARC record for {}".format(domain), severity="low",
            confidence=90, evidence="No v=DMARC1 record at _dmarc.{}."
            .format(domain),
            remediation="Publish a DMARC record starting with "
                        "p=none and aggregate reports; enforce "
                        "p=quarantine or p=reject only after the "
                        "reports confirm legitimate senders pass "
                        "alignment.",
            status="configuration"))
    elif dmarc_checked and dmarc.get("policy") == "none":
        findings.append(make_finding(
            "DMARC policy is p=none for {}".format(domain),
            severity="low", confidence=90, evidence=dmarc["detail"],
            remediation="Move to p=quarantine or p=reject only "
                        "after aggregate reports confirm every "
                        "legitimate sender passes alignment.",
            status="configuration"))
    dkim_found = []
    dkim_failed = []
    for selector in DKIM_SELECTORS:
        name = "{}._domainkey.{}".format(selector, domain)
        values, status, meta = _query_with_meta(name, "TXT", ctx.timeout)
        queries.append(meta)
        normalized = _normalize_dns_status(status)
        if normalized not in answered:
            dkim_failed.append(normalized)
            continue
        parsed = parse_dkim_record(values)
        if parsed:
            dkim_found.append(selector)
            rows.append({
                "label": "DKIM {}".format(selector),
                "value": "revoked (empty p=)" if parsed["revoked"]
                         else "no public key tag (p= missing) - "
                              "not a revoked key"
                         if not parsed.get("key_present", True)
                         else "{} key, {} chars{}".format(
                             parsed["key_type"],
                             parsed["key_length_chars"],
                             ", testing mode" if parsed["testing"] else "")})
            if parsed["revoked"]:
                findings.append(make_finding(
                    "DKIM selector {} is revoked for {}".format(
                        selector, domain),
                    severity="info", confidence=90,
                    evidence="Empty p= tag at {}._domainkey.{}."
                    .format(selector, domain),
                    remediation="Remove the revoked selector record "
                                "if it is no longer used.",
                    status="configuration"))
    if not dkim_found:
        if dkim_failed:
            rows.append({"label": "DKIM",
                         "value": "not checked ({})".format(dkim_failed[0])})
        else:
            rows.append({"label": "DKIM",
                         "value": "no common selector found ({} checked)"
                                  .format(len(DKIM_SELECTORS))})
    elif dkim_failed:
        rows.append({"label": "DKIM",
                     "value": "{} selector(s) not checked ({})".format(
                         len(dkim_failed), dkim_failed[0])})
    caa = parse_caa_record(records.get("CAA", []))
    if records.get("CAA"):
        rows.append({"label": "CAA analysis",
                     "value": "issue={} issuewild={} iodef={}".format(
                         ", ".join(caa["issue"]) or "-",
                         ", ".join(caa["issuewild"]) or "-",
                         ", ".join(caa["iodef"]) or "-")})
    elif statuses.get("CAA") in answered:
        findings.append(make_finding(
            "No CAA record for {}".format(domain), severity="info",
            confidence=90,
            evidence="No CAA record restricts certificate issuance.",
            remediation="Publish a CAA record naming your "
                        "certificate authority.",
            status="configuration"))
    # DNSSEC presence: DS (parent) and DNSKEY (zone) via the engine.
    # Presence only; a failed query is "not checked", never absent.
    dnssec = {"ds": [], "dnskey": [], "status": "UNKNOWN"}
    if "NXDOMAIN" in statuses.values():
        dnssec["status"] = "NXDOMAIN"
        rows.append({"label": "DNSSEC",
                     "value": "NXDOMAIN - domain does not exist"})
    else:
        dnssec_failed = []
        for rtype in ("DS", "DNSKEY"):
            values, status, meta = _query_with_meta(
                domain, rtype, ctx.timeout)
            queries.append(meta)
            statuses[rtype] = _normalize_dns_status(status)
            dnssec[rtype.lower()] = values[:10]
            if statuses[rtype] not in answered:
                dnssec_failed.append(statuses[rtype])
        if dnssec["ds"] or dnssec["dnskey"]:
            dnssec["status"] = "SUCCESS"
            rows.append({"label": "DNSSEC",
                         "value": "present ({} DS, {} DNSKEY record(s))"
                                  .format(len(dnssec["ds"]),
                                          len(dnssec["dnskey"]))})
        elif dnssec_failed:
            dnssec["status"] = dnssec_failed[0]
            rows.append({"label": "DNSSEC",
                         "value": "not checked ({})".format(
                             dnssec_failed[0])})
        else:
            dnssec["status"] = "NO_DATA"
            rows.append({"label": "DNSSEC",
                         "value": "no DS/DNSKEY records found"})
    # AXFR against the zone's own nameservers only.
    axfr = _axfr_check(domain, records.get("NS", []),
                       timeout=float(ctx.timeout))
    for entry in axfr:
        rows.append({"label": "AXFR {}".format(entry["ns"]),
                     "value": "{} ({} record(s))".format(
                         entry["status"], entry["records"])})
        if entry["status"] == "allowed":
            findings.append(make_finding(
                "Zone transfer (AXFR) allowed by {}".format(entry["ns"]),
                severity="medium", confidence=95,
                evidence="AXFR for {} returned {} record(s) from {}."
                .format(domain, entry["records"], entry["ns"]),
                remediation="Restrict zone transfers to your "
                            "secondary nameservers only.",
                status="confirmed"))
    if not axfr:
        if statuses.get("NS") in answered:
            rows.append({"label": "AXFR",
                         "value": "not checked (no NS records)"})
        else:
            rows.append({"label": "AXFR",
                         "value": "not checked ({})".format(
                             statuses.get("NS", "UNKNOWN"))})
    overall = _dns_overall_status(
        [q["status"] for q in queries])
    summary = (
        "DNS enumeration for {}: {} row(s), status {}; SPF {}, "
        "DMARC {}, DKIM selector(s) {}, AXFR {}.".format(
            domain, len(rows), overall,
            spf["spf"] if txt_checked else "not checked",
            dmarc["dmarc"] if dmarc_checked else "not checked",
            ", ".join(dkim_found) or
            ("not checked" if dkim_failed else "none"),
            ", ".join("{}:{}".format(e["ns"], e["status"])
                      for e in axfr) or "not checked"))
    return ToolResult(
        "dns-enum", "DNS Enumeration", domain, rows, summary,
        {"status": overall,
         "records": {k: v[:50] for k, v in records.items()},
         "statuses": statuses,
         "spf": spf if txt_checked else {"spf": "not checked"},
         "dmarc": dmarc if dmarc_checked else {"dmarc": "not checked"},
         "dkim_selectors": dkim_found, "caa": caa, "axfr": axfr,
         "dnssec": dnssec,
         "queries": queries},
        findings)


# ---------------------------------------------------------------------------
# 55 - WHOIS Intelligence
# ---------------------------------------------------------------------------

_WHOIS_DATE_FORMATS = (
    "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d", "%d-%b-%Y", "%Y.%m.%d", "%d.%m.%Y", "%m/%d/%Y",
    "%Y/%m/%d", "%d %B %Y", "%B %d, %Y",
)


def parse_whois_date(text):
    """Parse one WHOIS date into an aware datetime or None (pure)."""
    raw = str(text or "").strip()
    if not raw:
        return None
    cleaned = raw.replace("Z", "+0000") if raw.endswith("Z") else raw
    cleaned = re.sub(r"([+-]\d{2}):(\d{2})$", r"\1\2", cleaned)
    for fmt in _WHOIS_DATE_FORMATS:
        try:
            parsed = datetime.strptime(cleaned[:len(cleaned)], fmt)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    match = re.search(r"(\d{4})-(\d{2})-(\d{2})", raw)
    if match:
        try:
            return datetime(int(match.group(1)), int(match.group(2)),
                            int(match.group(3)), tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def parse_whois_intel(text: str, now=None) -> dict:
    """Extended WHOIS parse: registrar, dates, status, age signals.

    The raw reply is never stored (registrant PII); only the
    parsed fields below leave this function.
    """
    now = now or datetime.now(timezone.utc)
    parsed = dict(parse_whois(text or ""))
    statuses = sorted(set(
        m.strip() for m in re.findall(
            r"^domain status:\s*(\S+)", text or "",
            re.IGNORECASE | re.MULTILINE)))
    if statuses:
        parsed["status"] = ", ".join(statuses)
    dnssec = re.search(r"^dnssec:\s*(.+)$", text or "",
                       re.IGNORECASE | re.MULTILINE)
    if dnssec:
        parsed["dnssec"] = dnssec.group(1).strip()
    created = parse_whois_date(parsed.get("creation_date", ""))
    expiry = parse_whois_date(parsed.get("expiry_date", ""))
    updated = parse_whois_date(parsed.get("updated_date", ""))
    intel = {"fields": parsed, "created": created, "expiry": expiry,
             "updated": updated, "age_days": None,
             "expiry_days": None, "recently_registered": False,
             "expiring_soon": False, "expired": False}
    if created:
        intel["age_days"] = max(0, (now - created).days)
        intel["recently_registered"] = intel["age_days"] < 30
    if expiry:
        intel["expiry_days"] = (expiry - now).days
        intel["expired"] = intel["expiry_days"] < 0
        intel["expiring_soon"] = 0 <= intel["expiry_days"] <= 30
    return intel


class _WhoisTextResult(tuple):
    """``(server, reply)`` plus per-call metadata (never the reply).

    Metadata travels with the result instead of a module global,
    so the raw WHOIS reply (registrant PII) is never retained in
    shared state and concurrent runs cannot cross metadata.
    """

    def __new__(cls, server, reply, meta=None):
        self = super().__new__(cls, (server, reply))
        self.meta = meta or {}
        return self


def _whois_text(domain: str, timeout: int):
    """IANA referral + registry query; returns (server, reply).

    Uses the shared WHOIS lookup: an IANA bootstrap failure falls
    back to the known TLD server, and a classified
    ``WhoisLookupError`` is raised when every server fails. A
    NOT_FOUND answer (no such registration) is returned, not
    raised. The returned tuple carries ``.meta`` with status,
    servers tried and the reply hash/size — never the raw reply.
    """
    outcome = whois_lookup(domain, timeout=timeout)
    meta = {key: outcome.get(key) for key in (
        "status", "servers_tried", "reply_sha256", "reply_bytes",
        "iana_error", "referral_rejected")}
    if outcome["status"] not in ("SUCCESS", "NOT_FOUND"):
        from isf.plugins.new_tools import WhoisLookupError
        error = WhoisLookupError(outcome["status"], outcome["error"],
                                 server=outcome["server"])
        error.meta = meta
        raise error
    return _WhoisTextResult(outcome["server"], outcome["reply"], meta)


def run_whois_intel(ctx: ToolContext) -> Optional[ToolResult]:
    """[55] WHOIS with registrar, status, age and expiry signals."""
    domain = _domain_target(
        ctx, "\n[?] Enter domain (e.g. example.com): ")
    if domain is None:
        return None
    if not ctx.require_authorization(domain):
        return None
    try:
        whois_result = _whois_text(domain, ctx.timeout)
        server, reply = whois_result
        whois_meta = getattr(whois_result, "meta", {}) or {}
    except (socket.timeout, OSError, ValueError) as exc:
        status = getattr(exc, "status", "SERVER_UNAVAILABLE")
        whois_meta = getattr(exc, "meta", {}) or {}
        _fail(ctx, "WHOIS query failed ({}): {}".format(status, exc))
        return ToolResult(
            "whois-intel", "WHOIS Intelligence", domain,
            [{"label": "Domain", "value": domain},
             {"label": "Status", "value": status},
             {"label": "Error", "value": str(exc)}],
            "WHOIS intelligence for {} failed: {}.".format(domain, status),
            {"status": status, "error": str(exc),
             "servers_tried": whois_meta.get("servers_tried", [])})
    intel = parse_whois_intel(reply)
    fields = intel["fields"]
    whois_status = whois_meta.get("status") or "SUCCESS"
    if whois_status == "NOT_FOUND":
        fields = {}
    labels = {"registrar": "Registrar", "creation_date": "Created",
              "expiry_date": "Expires", "updated_date": "Updated",
              "registrant_org": "Registrant org",
              "name_servers": "Name servers", "status": "Domain status",
              "dnssec": "DNSSEC"}
    rows = [{"label": "Domain", "value": domain},
            {"label": "WHOIS server", "value": server},
            {"label": "Status", "value": whois_status}]
    for key, label in labels.items():
        if fields.get(key):
            rows.append({"label": label,
                         "value": _clean_text(fields[key])})
    if whois_status != "NOT_FOUND" and intel["age_days"] is not None:
        rows.append({"label": "Domain age",
                     "value": "{} day(s){}".format(
                         intel["age_days"],
                         " (recently registered)"
                         if intel["recently_registered"] else "")})
    if whois_status != "NOT_FOUND" and intel["expiry_days"] is not None:
        rows.append({"label": "Expiry countdown",
                     "value": "{} day(s){}".format(
                         intel["expiry_days"],
                         " (expired)" if intel["expired"] else
                         " (expiring soon)"
                         if intel["expiring_soon"] else "")})
    if whois_status == "NOT_FOUND":
        rows.append({"label": "Result",
                     "value": "No matching registration found."})
    elif not fields:
        rows.append({"label": "Result",
                     "value": "No standard fields parsed."})
    findings = []
    if whois_status != "NOT_FOUND" and intel["recently_registered"]:
        findings.append(make_finding(
            "Recently registered domain: {}".format(domain),
            severity="info", confidence=90,
            evidence="Registered {} day(s) ago.".format(intel["age_days"]),
            remediation="Treat very new domains with extra care in "
                        "mail and web trust decisions.",
            status="informational"))
    if whois_status != "NOT_FOUND" and intel["expired"]:
        findings.append(make_finding(
            "Domain registration expired: {}".format(domain),
            severity="medium", confidence=90,
            evidence="Expiry was {} day(s) ago.".format(
                -intel["expiry_days"]),
            remediation="Renew the registration or remove DNS "
                        "records that point at it.",
            status="configuration"))
    elif intel["expiring_soon"]:
        findings.append(make_finding(
            "Domain expiring soon: {}".format(domain),
            severity="low", confidence=90,
            evidence="{} day(s) until expiry.".format(
                intel["expiry_days"]),
            remediation="Renew the registration before it lapses.",
            status="configuration"))
    summary = ("WHOIS intelligence for {} via {}: NOT_FOUND - no "
               "matching registration found.".format(domain, server)
               if whois_status == "NOT_FOUND" else
               "WHOIS intelligence for {} via {}: age {}, expiry {}.".format(
        domain, server,
        "{} day(s)".format(intel["age_days"])
        if intel["age_days"] is not None else "unknown",
        "{} day(s)".format(intel["expiry_days"])
        if intel["expiry_days"] is not None else "unknown"))
    return ToolResult(
        "whois-intel", "WHOIS Intelligence", domain, rows, summary,
        {"server": server, "status": whois_status, "fields": fields,
         "servers_tried": whois_meta.get("servers_tried", [server]),
         "reply_sha256": whois_meta.get("reply_sha256", ""),
         "reply_bytes": whois_meta.get("reply_bytes", 0),
         "age_days": intel["age_days"],
         "expiry_days": intel["expiry_days"],
         "recently_registered": intel["recently_registered"]},
        findings)


# ---------------------------------------------------------------------------
# 56 - IP Intelligence
# ---------------------------------------------------------------------------

_HOSTING_KEYWORDS = ("hosting", "cloud", "datacenter", "data center",
                     "vps", "server", "amazon", "google", "microsoft",
                     "digitalocean", "linode", "vultr", "ovh", "hetzner",
                     "cloudflare", "akamai", "fastly")


def _reverse_dns(ip: str, timeout: float = 5.0) -> str:
    """Reverse DNS via the shared DNS engine, with a real timeout.

    ``socket.gethostbyaddr`` has no timeout and can hang a scan;
    the engine query is bounded by ``timeout`` seconds.
    """
    ptr_name = _reverse_name(ip)
    if not ptr_name:
        return ""
    try:
        result = _query_dns(ptr_name, "PTR", timeout=max(1.0, timeout))
    except Exception:
        return ""
    return result.values[0] if result.values else ""


def _ip_geo(ip: str, timeout: int):
    """ASN/geo/hosting for one public IP via the shared providers."""
    if ":" not in ip:
        result = ip_api_lookup_detailed(ip, timeout=timeout)
        return result.get("data"), (result.get("error") or {}).get("detail", "")
    # IPv6: ipwho.is over the SSRF-guarded fetch.
    try:
        response = safe_fetch(
            get_session(timeout=timeout, retries=1),
            "https://ipwho.is/{}".format(quote(ip, safe=":")),
            timeout=timeout)
        payload = response.json()
    except (SSRFBlockedError, requests.RequestException, ValueError) as exc:
        return None, "lookup failed: {}".format(type(exc).__name__)
    if not isinstance(payload, dict) or payload.get("success") is not True:
        return None, "provider refused the lookup"
    connection = payload.get("connection") or {}
    asn = connection.get("asn")
    return {
        "query": payload.get("ip"), "country": payload.get("country"),
        "city": payload.get("city"), "regionName": payload.get("region"),
        "isp": connection.get("isp"), "org": connection.get("org"),
        "as": "AS{}".format(asn) if asn else None,
        "lat": payload.get("latitude"), "lon": payload.get("longitude"),
        "source": "ipwho.is",
    }, ""


def run_ip_intel(ctx: ToolContext) -> Optional[ToolResult]:
    """[56] Resolve a host, reverse DNS, ASN/geo/hosting per IP.

    A private/local address is classified and reported as such;
    it is never geolocated as if it were a public address.
    """
    raw = ctx.target or ctx.ask(
        "\n[?] Enter host, domain or IP: ", key="target")
    raw = (raw or "").strip()
    if not raw:
        return _fail(ctx, "A host, domain or IP is required.")
    try:
        literal = ipaddress.ip_address(raw.strip("[]"))
        target, ips = str(literal), [str(literal)]
    except ValueError:
        try:
            target = validate_host(normalize_domain(raw) or raw)
        except ValueError as exc:
            return _fail(ctx, str(exc))
        ips = None
    if not ctx.require_authorization(target):
        return None
    if ips is None:
        try:
            enforce_scope_host(target)
        except SSRFBlockedError as exc:
            return _fail(ctx, describe_fetch_error(exc))
        ips = resolve_hostname(target, timeout=float(ctx.timeout))
        if not ips:
            return _fail(ctx, "Could not resolve {}.".format(target))
    rows = []
    findings = []
    for ip in ips[:8]:
        public = is_public_ip(ip)
        reverse = _reverse_dns(ip) if public else ""
        row = {"ip": ip,
               "type": "public" if public else "non-public",
               "reverse_dns": reverse or "-",
               "asn": "-", "isp_org": "-", "location": "-",
               "hosting": "-"}
        if not public:
            row["location"] = "not geolocated (non-public address)"
        else:
            data, error = _ip_geo(ip, ctx.timeout)
            if data:
                row["asn"] = str(data.get("as") or "-")
                row["isp_org"] = " / ".join(
                    str(v) for v in (data.get("isp"), data.get("org"))
                    if v) or "-"
                row["location"] = ", ".join(
                    str(v) for v in (data.get("city"),
                                     data.get("regionName"),
                                     data.get("country")) if v) or "-"
                haystack = "{} {}".format(
                    data.get("isp") or "", data.get("org") or "").lower()
                hosting = data.get("hosting")
                if hosting is True or any(
                        word in haystack for word in _HOSTING_KEYWORDS):
                    row["hosting"] = "hosting/cloud network signal"
                elif hosting is False:
                    row["hosting"] = "not flagged as hosting"
                else:
                    row["hosting"] = "no hosting signal"
            else:
                row["location"] = "lookup unavailable: {}".format(
                    _clean_text(error, 160))
        rows.append(row)
    summary = "IP intelligence for {}: {} address(es) ({} public).".format(
        target, len(rows),
        sum(1 for r in rows if r["type"] == "public"))
    return ToolResult("ip-intel", "IP Intelligence", target, rows,
                      summary, {"addresses": ips[:8]}, findings)


# ---------------------------------------------------------------------------
# 57 - Email Intelligence
# ---------------------------------------------------------------------------

DISPOSABLE_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com",
    "tempmail.com", "temp-mail.org", "throwawaymail.com",
    "yopmail.com", "getnada.com", "sharklasers.com", "grr.la",
    "dispostable.com", "maildrop.cc", "fakeinbox.com", "trashmail.com",
    "mintemail.com", "mohmal.com", "emailondeck.com", "tempinbox.com",
    "spamgourmet.com", "mytemp.email", "tempr.email", "discard.email",
    "mailnesia.com", "burnermail.io", "inboxkitten.com", "tempail.com",
    "33mail.com", "anonaddy.com", "simplelogin.com", "duck.com",
}
ROLE_PREFIXES = {"admin", "administrator", "info", "support", "sales",
                 "contact", "help", "webmaster", "postmaster", "abuse",
                 "security", "noreply", "no-reply", "billing", "hr",
                 "office", "team", "hello", "enquiries", "inquiries"}

_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9]([A-Za-z0-9-]*"
    r"[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$")


def parse_email_target(raw: str):
    """Return (email_or_empty, domain) or raise ValueError (pure)."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("An email address or domain is required.")
    if "@" in text:
        if len(text) > 254 or not _EMAIL_RE.match(text):
            raise ValueError(
                "Invalid email address '{}'. Use name@example.com "
                "or a plain domain.".format(text))
        local, domain = text.rsplit("@", 1)
        if len(local) > 64 or local.startswith(".") or local.endswith("."):
            raise ValueError("Invalid email local part.")
        return text.lower(), validate_domain(domain)
    return "", validate_domain(text)


def _gravatar_exists(email: str, timeout: int):
    """Gravatar existence by MD5 hash; True/False/None(unknown)."""
    digest = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
    try:
        response = safe_fetch(
            get_session(timeout=timeout, retries=1),
            "https://www.gravatar.com/avatar/{}?d=404&s=80".format(digest),
            timeout=timeout)
    except (SSRFBlockedError, requests.RequestException):
        return None
    if response.status_code == 200:
        return True
    if response.status_code == 404:
        return False
    return None


def run_email_intel(ctx: ToolContext) -> Optional[ToolResult]:
    """[57] Email/domain mail posture: MX, SPF, DMARC, disposable
    and role-account signals, Gravatar existence. No breach data,
    no people enumeration."""
    raw = ctx.target or ctx.ask(
        "\n[?] Enter email address or domain: ", key="target")
    try:
        email, domain = parse_email_target(raw or "")
    except ValueError as exc:
        return _fail(ctx, str(exc))
    if not ctx.require_authorization(email or domain):
        return None
    rows = [{"label": "Domain", "value": domain}]
    findings = []
    if email:
        local = email.split("@")[0]
        rows.append({"label": "Email", "value": email})
        rows.append({"label": "Format", "value": "valid"})
        rows.append({"label": "Role account",
                     "value": "yes ({})".format(local)
                     if local in ROLE_PREFIXES else "no"})
    disposable = domain in DISPOSABLE_DOMAINS
    rows.append({"label": "Disposable domain",
                 "value": "yes" if disposable else "no"})
    if disposable:
        findings.append(make_finding(
            "Disposable email domain: {}".format(domain),
            severity="info", confidence=90,
            evidence="{} is a known disposable-mail domain.".format(domain),
            remediation="Require a durable address for accounts "
                        "that need recovery or billing contact.",
            status="informational"))
    answered = ("SUCCESS", "NO_DATA", "NXDOMAIN")
    mx, mx_raw_status = _dns_query(domain, "MX", timeout=ctx.timeout)
    mx_status = _normalize_dns_status(mx_raw_status)
    mx_checked = mx_status in answered
    null_mx = any(value.split()[-1:] == ["."] or value.strip() == "0 ."
                  for value in mx)
    if mx:
        mx_value = ", ".join(mx) + (" (null MX: domain accepts "
                                     "no mail)" if null_mx else "")
    elif mx_checked:
        mx_value = "none ({})".format(mx_status)
    else:
        mx_value = "not checked ({})".format(mx_status)
    rows.append({"label": "MX", "value": mx_value})
    # Missing-MX finding only on an answered query with no MX
    # records (NO_DATA / NXDOMAIN). A timeout is inconclusive and
    # must never be reported as missing mail routing.
    if mx_checked and not mx:
        findings.append(make_finding(
            "No MX records for {}".format(domain), severity="low",
            confidence=90,
            evidence="The domain publishes no MX record ({})."
                     .format(mx_status),
            remediation="Publish MX records if the domain receives "
                        "mail; otherwise publish a null MX (0 .).",
            status="configuration"))
    txt, txt_raw_status = _dns_query(domain, "TXT", timeout=ctx.timeout)
    txt_status = _normalize_dns_status(txt_raw_status)
    txt_checked = txt_status in answered
    spf = parse_spf_record(txt)
    rows.append({"label": "SPF", "value": "{} - {}".format(
        spf["spf"], spf["detail"]) if txt_checked
        else "not checked ({})".format(txt_status)})
    if spf.get("verdict") and txt_checked:
        rows.append({"label": "SPF policy", "value": spf["verdict"]})
    dmarc_values, dmarc_raw_status = _dns_query(
        "_dmarc." + domain, "TXT", timeout=ctx.timeout)
    dmarc_status = _normalize_dns_status(dmarc_raw_status)
    dmarc_checked = dmarc_status in answered
    dmarc = parse_dmarc_record(dmarc_values)
    rows.append({"label": "DMARC", "value": "{} - {}".format(
        dmarc["dmarc"], dmarc["detail"]) if dmarc_checked
        else "not checked ({})".format(dmarc_status)})
    if dmarc_checked and dmarc.get("policy"):
        rows.append({"label": "DMARC policy",
                     "value": "p={}".format(dmarc["policy"])})
    if email:
        gravatar = _gravatar_exists(email, ctx.timeout)
        rows.append({"label": "Gravatar",
                     "value": "profile image exists" if gravatar is True
                     else "no profile image" if gravatar is False
                     else "check unavailable"})
    summary = (
        "Email intelligence for {}: MX {}, SPF {}, DMARC {}{}."
        .format(email or domain,
                "present" if mx else
                "none" if mx_checked else "not checked",
                spf["spf"] if txt_checked else "not checked",
                dmarc["dmarc"] if dmarc_checked else "not checked",
                ", disposable domain" if disposable else ""))
    return ToolResult(
        "email-intel", "Email Intelligence", email or domain, rows,
        summary,
        {"domain": domain, "mx": mx, "mx_status": mx_status,
         "status": _dns_overall_status(
             [mx_status, txt_status, dmarc_status]),
         "spf": spf if txt_checked else {"spf": "not checked"},
         "spf_status": txt_status,
         "dmarc": dmarc if dmarc_checked else {"dmarc": "not checked"},
         "dmarc_status": dmarc_status,
         "disposable": disposable}, findings)


# ---------------------------------------------------------------------------
# 58 - SSL Certificate Discovery
# ---------------------------------------------------------------------------

def _pinned_tls_connect(host: str, port: int, timeout: float,
                        allow_private: bool, context, ips=None,
                        server_hostname="__host__", session=None):
    """Connect to a validated IP; TLS SNI/cert host stays original.

    Delegates to the shared TLS engine in isf.plugins.web (the
    same engine tool 19 ssl-info uses) so pinning, SNI and
    verification behaviour exist exactly once.
    """
    return _shared_pinned_tls_connect(
        host, port, timeout, allow_private, context, ips=ips,
        server_hostname=server_hostname, session=session)


def _ig_connector(host, port, timeout, allow_private, context,
                  ips=None, server_hostname="__host__", session=None):
    # Resolve through this module's global so the connector seam
    # stays patchable in tests.
    return _pinned_tls_connect(
        host, port, timeout, allow_private, context, ips=ips,
        server_hostname=server_hostname, session=session)


def _fetch_tls(host: str, port: int, timeout: float,
               allow_private: bool = False) -> dict:
    """Leaf certificate + handshake facts from a pinned connection.

    Shared-engine fetch: verification ON against the system trust
    store first; an unverified inspection retry only reads the
    presented certificate after a verification failure and never
    upgrades the trust verdict.
    """
    fetched = fetch_tls_certificate(
        host, port, timeout, allow_private, connector=_ig_connector)
    chain = []
    for der in fetched.get("chain_ders") or []:
        info = parse_certificate_der(der)
        if info:
            chain.append(info.get("subject_cn") or info.get("subject")
                         or "")
    cipher = fetched.get("cipher")
    return {"cert": fetched.get("cert") or {},
            "tls_version": fetched.get("tls_version"),
            "cipher": cipher,
            "cipher_analysis": analyze_cipher(
                cipher[0], protocol=fetched.get("tls_version"),
                bits=cipher[2] if cipher and len(cipher) > 2 else None)
            if cipher else None,
            "chain_ok": bool(fetched.get("chain_ok")),
            "chain_error": fetched.get("chain_error") or "",
            "chain": chain,
            "trust_status": fetched.get("trust_status"),
            "certificate_der_info": parse_certificate_der(
                fetched.get("cert_der"))}


def _legacy_tls_accepted(host: str, port: int, timeout: float,
                         allow_private: bool = False):
    """Probe legacy TLS (<=1.1) with a real capped handshake.

    Shared-engine probe: ``accepted`` is True only when a legacy
    handshake actually completed, False only when the server
    rejected the legacy protocol, and None (inconclusive) for
    network, DNS, timeout or local-configuration failures.
    """
    return _legacy_tls_probe(host, port, timeout, allow_private,
                             connector=_ig_connector)


def run_ssl_discovery(ctx: ToolContext) -> Optional[ToolResult]:
    """[58] Certificate, SANs, issuer, expiry, TLS version/cipher,
    weak-TLS signals and CT-log names for the domain."""
    raw = ctx.target or ctx.ask(
        "\n[?] Enter domain or host (e.g. example.com): ", key="target")
    try:
        # Shared target normalisation with tool 19: domain, URL or
        # host:port; --port overrides any port in the target text.
        host, port = parse_tls_target(raw, ctx.options.get("port"))
    except ValueError as exc:
        return _fail(ctx, str(exc))
    if not ctx.require_authorization("{}:{}".format(host, port)):
        return None
    allow_private = bool(ctx.options.get("allow_private", False))
    try:
        tls = _fetch_tls(host, port, float(ctx.timeout), allow_private)
    except SSRFBlockedError as exc:
        return _fail(ctx, describe_fetch_error(exc))
    except (socket.timeout, OSError, ssl.SSLError) as exc:
        return _fail(ctx, "TLS connection to {}:{} failed: {}".format(
            host, port, exc))
    cert = tls.get("cert") or {}
    subject = dict(item[0] for item in cert.get("subject", []) if item)
    issuer = dict(item[0] for item in cert.get("issuer", []) if item)
    sans = _san_dns_names(cert)
    not_before, not_after = _parse_cert_dates(cert)
    date_status, days_left = _cert_date_status(not_before, not_after)
    matched, match_kind, matched_name = _match_hostname(cert, host)
    self_signed = bool(subject) and subject == issuer
    legacy_raw = _legacy_tls_accepted(
        host, port, float(ctx.timeout), allow_private)
    if isinstance(legacy_raw, dict):
        legacy = legacy_raw.get("accepted")
        legacy_detail = str(legacy_raw.get("detail") or "")
        legacy_version = str(legacy_raw.get("negotiated_version") or "")
    else:
        legacy = legacy_raw
        legacy_detail = ""
        legacy_version = ""
    cipher = tls.get("cipher")
    rows = [
        {"label": "Host", "value": "{}:{}".format(host, port)},
        {"label": "Subject", "value": subject.get("commonName", "N/A")},
        {"label": "Issuer", "value": issuer.get(
            "organizationName", issuer.get("commonName", "N/A"))},
        {"label": "Serial", "value": str(cert.get("serialNumber", "N/A"))},
        {"label": "Issued on", "value": str(cert.get("notBefore", "N/A"))},
        {"label": "Expires on", "value": str(cert.get("notAfter", "N/A"))},
        {"label": "Validity", "value": "{} ({} day(s) left)".format(
            date_status, days_left)},
        {"label": "TLS version", "value": tls.get("tls_version") or "N/A"},
        {"label": "Cipher suite",
         "value": "{} ({} bits, {})".format(cipher[0], cipher[2], cipher[1])
         if cipher else "N/A"},
        {"label": "Cipher assessment",
         "value": "{} - key exchange {}, encryption {} {}, "
                  "forward secrecy {}".format(
                      (tls.get("cipher_analysis") or analyze_cipher(
                          cipher[0] if cipher else None)).get("assessment"),
                      (tls.get("cipher_analysis") or {}).get(
                          "key_exchange", "unknown"),
                      (tls.get("cipher_analysis") or {}).get(
                          "encryption", "unknown"),
                      (tls.get("cipher_analysis") or {}).get(
                          "mode", ""),
                      (tls.get("cipher_analysis") or {}).get(
                          "forward_secrecy"))},
        {"label": "Hostname check",
         "value": "PASS ({})".format(matched_name) if matched
         else "FAIL - no SAN matches {}".format(host)},
        {"label": "Trust chain",
         "value": "PASS - verified against the system trust store"
         if tls.get("chain_ok") else "FAIL - {}".format(
             tls.get("chain_error") or "untrusted chain")},
        {"label": "Self-signed", "value": "yes" if self_signed else "no"},
        {"label": "Legacy TLS (<=1.1)",
         "value": "accepted" if legacy is True else
         "not accepted" if legacy is False else
         "inconclusive - legacy probe could not be completed"},
        # Certificate facts and protocol negotiation are separate
        # checks: a valid certificate says nothing about which TLS
        # versions the server accepts, and vice versa. Both rows
        # report only what was actually observed in the handshake.
        {"label": "Certificate check",
         "value": "{} - chain {}, hostname {}, validity {}".format(
             "PASS" if (tls.get("chain_ok") and matched
                        and date_status == "valid") else "FAIL",
             "verified" if tls.get("chain_ok") else "untrusted",
             "match" if matched else "mismatch", date_status)},
        {"label": "Protocol negotiation",
         "value": "negotiated {} with cipher {} (actual handshake)"
                  .format(tls.get("tls_version") or "unknown version",
                          cipher[0] if cipher else "unknown cipher")},
        {"label": "Legacy TLS probe",
         "value": ("accepted - {}".format(
                        legacy_detail or "legacy handshake completed")
                    if legacy is True else
                    "not accepted - {}".format(
                        legacy_detail or "server rejected legacy TLS")
                    if legacy is False else
                    "inconclusive - {}".format(
                        legacy_detail or "probe could not be completed"))},
        {"label": "Alt names",
         "value": ", ".join(sans[:20]) if sans else "None"},
    ]
    if tls.get("chain"):
        rows.append({"label": "Verified chain",
                     "value": " -> ".join(tls["chain"])})
    findings = []
    if date_status == "expired":
        findings.append(make_finding(
            "Expired certificate on {}".format(host),
            severity="high", confidence=95,
            evidence="Expired {} day(s) ago.".format(-days_left),
            remediation="Install a renewed certificate.",
            status="confirmed"))
    elif date_status == "valid" and days_left <= 30:
        findings.append(make_finding(
            "Certificate expiring soon on {}".format(host),
            severity="low", confidence=95,
            evidence="{} day(s) left.".format(days_left),
            remediation="Renew the certificate before it expires.",
            status="configuration"))
    if self_signed:
        findings.append(make_finding(
            "Self-signed certificate on {}".format(host),
            severity="medium", confidence=90,
            evidence="Subject and issuer are identical.",
            remediation="Use a certificate from a trusted CA for "
                        "public services.",
            status="configuration"))
    if legacy is True:
        findings.append(make_finding(
            "Legacy TLS accepted on {}".format(host),
            severity="medium", confidence=90,
            evidence="The server completed a TLS 1.1 or below "
                     "handshake.",
            remediation="Disable TLS 1.0/1.1; require TLS 1.2+.",
            status="confirmed"))
    if not matched:
        findings.append(make_finding(
            "Certificate hostname mismatch on {}".format(host),
            severity="medium", confidence=90,
            evidence="SANs: {}".format(", ".join(sans) or "none"),
            remediation="Install a certificate covering {}.".format(host),
            status="configuration"))
    # CT log names for the domain (fixed-host crt.sh fetch).
    ct_names, ct_status, ct_detail = [], "skipped", "IP target"
    try:
        domain = validate_domain(host)
    except ValueError:
        domain = ""
    if domain:
        ct_names, ct_status, ct_detail = _crtsh_names(ctx, domain)
        rows.append({"label": "CT log names (crt.sh)",
                     "value": "{} name(s) - {}".format(
                         len(ct_names), ct_detail)})
        if ct_names:
            rows.append({"label": "CT names sample",
                         "value": ", ".join(ct_names[:20])})
    summary = (
        "SSL discovery for {}:{}: {} {}, expires in {} day(s), "
        "CT log {} name(s).".format(
            host, port, tls.get("tls_version") or "TLS",
            "verified" if tls.get("chain_ok") else "untrusted chain",
            days_left, len(ct_names)))
    return ToolResult(
        "ssl-discovery", "SSL Certificate Discovery", host, rows,
        summary,
        {"port": port, "subject_alt_names": sans,
         "tls_version": tls.get("tls_version"),
         "cipher": list(cipher) if cipher else None,
         "chain_ok": bool(tls.get("chain_ok")),
         "self_signed": self_signed, "legacy_tls": legacy,
         "legacy_tls_detail": legacy_detail,
         "legacy_negotiated_version": legacy_version,
         "certificate_ok": bool(tls.get("chain_ok") and matched
                                and date_status == "valid"),
         "protocol": {"negotiated_version": tls.get("tls_version"),
                      "cipher": list(cipher) if cipher else None,
                      "legacy_accepted": legacy},
         "days_left": days_left, "ct_names": ct_names[:200],
         "ct_status": ct_status,
         "cipher_analysis": tls.get("cipher_analysis"),
         "certificate_der_info": tls.get("certificate_der_info")},
        findings)


# ---------------------------------------------------------------------------
# 52 - SpiderFoot Integration
# ---------------------------------------------------------------------------

def _find_spiderfoot():
    for name in ("spiderfoot", "sf.py", "spiderfoot-cli"):
        path = shutil.which(name)
        if path:
            return path
    return None


def _spiderfoot_rows(records):
    rows = []
    findings = []
    for record in records[:MAX_ROWS]:
        if not isinstance(record, dict):
            continue
        lowered = {str(k).strip().lower(): v for k, v in record.items()}
        event_type = _clean_text(
            lowered.get("type") or lowered.get("event_type")
            or lowered.get("event") or "record", 120)
        data = _clean_text(
            lowered.get("data") or lowered.get("value")
            or lowered.get("result") or "", 500)
        module = _clean_text(
            lowered.get("module") or lowered.get("source")
            or lowered.get("source_module") or "-", 120)
        risk = _clean_text(
            lowered.get("risk") or lowered.get("severity") or "-", 40)
        rows.append({"type": event_type, "data": data,
                     "module": module, "risk": risk})
        if risk.lower() in ("high", "critical") or "vuln" in event_type.lower():
            findings.append(make_finding(
                "SpiderFoot {}: {}".format(event_type, data[:80]),
                severity="high" if risk.lower() == "critical" else "medium",
                confidence=50, evidence=data,
                remediation="Verify this SpiderFoot result against "
                            "the authorized target before acting.",
                status="potential_candidate", module=module))
    return rows, findings


def parse_spiderfoot_text(text: str):
    """Parse a SpiderFoot JSON or CSV export into (rows, findings)."""
    stripped = (text or "").strip()
    if not stripped:
        raise ValueError("The SpiderFoot export file is empty.")
    records = None
    if stripped[0] in "[{":
        try:
            payload = json.loads(stripped)
        except ValueError:
            payload = None
        if isinstance(payload, list):
            records = payload
        elif isinstance(payload, dict):
            for key in ("data", "results", "events", "records"):
                if isinstance(payload.get(key), list):
                    records = payload[key]
                    break
            if records is None:
                records = [payload]
    if records is None:
        reader = csv.DictReader(io.StringIO(stripped))
        if not reader.fieldnames:
            raise ValueError(
                "Could not parse the file as SpiderFoot JSON or CSV.")
        records = list(reader)
    return _spiderfoot_rows(records)


def _read_local_file(ctx, path_text, max_bytes, label):
    path = Path(str(path_text)).expanduser()
    try:
        info = path.stat()
    except OSError:
        return None, "{} file not found: {}".format(label, path)
    if not path.is_file():
        return None, "{} path is not a regular file: {}".format(label, path)
    if info.st_size > max_bytes:
        return None, "{} file is larger than {} MB.".format(
            label, max_bytes // (1024 * 1024))
    try:
        return path.read_text(encoding="utf-8", errors="replace"), ""
    except OSError as exc:
        return None, "Could not read {} file: {}".format(label, exc)


def _spiderfoot_command(executable: str, target: str):
    if Path(executable).name == "sf.py":
        return [sys.executable, executable, "-s", target, "-o", "json"]
    return [executable, "-s", target, "-o", "json"]


def run_spiderfoot(ctx: ToolContext) -> Optional[ToolResult]:
    """[52] SpiderFoot: import a JSON/CSV export, or run an
    installed SpiderFoot against an authorized target."""
    if ctx.options.get("from_api"):
        return _fail(ctx, "SpiderFoot import/run is a local CLI/menu "
                          "tool and is not available over the API.")
    mode = str(ctx.options.get("mode") or "auto").strip().lower()
    if mode not in ("auto", "import", "run"):
        return _fail(ctx, "--mode must be auto, import or run.")
    file_path = ctx.options.get("file")
    target = (ctx.target or "").strip()
    if ctx.interactive and not file_path and not target:
        answer = ctx.ask(
            "\n[?] SpiderFoot export file path (Enter to run a scan): ",
            key="file")
        if answer:
            file_path = answer
        else:
            target = ctx.ask("[?] Enter target domain/IP: ",
                             key="target").strip()
    if mode == "auto":
        mode = "import" if file_path else "run"
    executable = _find_spiderfoot()
    if mode == "import":
        if not file_path:
            return _fail(ctx, "Import mode needs --file <export.json|csv>.")
        text, error = _read_local_file(
            ctx, file_path, MAX_IMPORT_BYTES, "SpiderFoot export")
        if text is None:
            return _fail(ctx, error)
        try:
            rows, findings = parse_spiderfoot_text(text)
        except ValueError as exc:
            return _fail(ctx, str(exc))
        header = [{"type": "Mode", "data": "import",
                   "module": "-", "risk": "-"},
                  {"type": "File", "data": str(file_path),
                   "module": "-", "risk": "-"},
                  {"type": "SpiderFoot installed",
                   "data": executable or "not found (import still works)",
                   "module": "-", "risk": "-"},
                  {"type": "Records", "data": str(len(rows)),
                   "module": "-", "risk": "-"}]
        summary = "SpiderFoot import: {} record(s) from {}.".format(
            len(rows), file_path)
        return ToolResult(
            "spiderfoot", "SpiderFoot Integration", str(file_path),
            header + rows if rows else header, summary,
            {"mode": "import", "records": len(rows),
             "executable": executable}, findings)
    # Run mode: active, so the authorization gate applies here.
    if not target:
        return _fail(ctx, "Run mode needs a target (-t domain or IP) "
                          "or --file to import an export.")
    if len(target) > 253 or target.startswith("-") or any(
            ch in target for ch in " \t\r\n;|&$`\\\"'<>"):
        return _fail(ctx, "Invalid SpiderFoot target.")
    if ctx.interactive:
        if not ctx.require_authorization(target):
            return None
    elif not ctx.options.get("authorize"):
        return _fail(ctx, "SpiderFoot run mode contacts the target. "
                          "Re-run with --authorize to confirm you "
                          "have authorization to test it.")
    if not executable:
        rows = [
            {"label": "Mode", "value": "run"},
            {"label": "Target", "value": target},
            {"label": "SpiderFoot", "value": "not installed"},
            {"label": "Install (pipx)",
             "value": "pipx install spiderfoot"},
            {"label": "Install (apt, Kali/Debian)",
             "value": "sudo apt install spiderfoot"},
            {"label": "Import instead",
             "value": "isf --tool spiderfoot --file export.json"},
        ]
        return ToolResult(
            "spiderfoot", "SpiderFoot Integration", target, rows,
            "SpiderFoot is not installed, so no scan was run. "
            "Install it or import an existing export with --file.",
            {"mode": "run", "installed": False})
    command = _spiderfoot_command(executable, target)
    timeout = min(max(int(ctx.timeout) * 6, 60), 300)
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return _fail(ctx, "SpiderFoot timed out after {}s.".format(timeout))
    except OSError as exc:
        return _fail(ctx, "Could not run SpiderFoot: {}".format(exc))
    output = (completed.stdout or "")[:5 * 1024 * 1024]
    rows, findings = [], []
    start = output.find("[")
    if start >= 0:
        try:
            rows, findings = parse_spiderfoot_text(output[start:])
        except ValueError:
            rows, findings = [], []
    header = [{"type": "Mode", "data": "run", "module": "-", "risk": "-"},
              {"type": "Target", "data": target, "module": "-", "risk": "-"},
              {"type": "Executable", "data": executable,
               "module": "-", "risk": "-"},
              {"type": "Exit code", "data": str(completed.returncode),
               "module": "-", "risk": "-"},
              {"type": "Records", "data": str(len(rows)),
               "module": "-", "risk": "-"}]
    if not rows:
        excerpt = _clean_text(
            (completed.stderr or output or "").strip()[:400], 400)
        if excerpt:
            header.append({"type": "Output excerpt", "data": excerpt,
                           "module": "-", "risk": "-"})
    return ToolResult(
        "spiderfoot", "SpiderFoot Integration", target,
        header + rows, "SpiderFoot scan of {}: {} record(s), "
        "exit code {}.".format(target, len(rows), completed.returncode),
        {"mode": "run", "installed": True, "executable": executable,
         "exit_code": completed.returncode, "records": len(rows)},
        findings)


# ---------------------------------------------------------------------------
# 59 - OSINT Report Generator
# ---------------------------------------------------------------------------

OSINT_MODULES = {
    "subdomain": ("subdomain-discovery", run_subdomain_discovery),
    "subdomain-discovery": ("subdomain-discovery", run_subdomain_discovery),
    "dns": ("dns-enum", run_dns_enum),
    "dns-enum": ("dns-enum", run_dns_enum),
    "whois": ("whois-intel", run_whois_intel),
    "whois-intel": ("whois-intel", run_whois_intel),
    "ip": ("ip-intel", run_ip_intel),
    "ip-intel": ("ip-intel", run_ip_intel),
    "email": ("email-intel", run_email_intel),
    "email-intel": ("email-intel", run_email_intel),
    "ssl": ("ssl-discovery", run_ssl_discovery),
    "ssl-discovery": ("ssl-discovery", run_ssl_discovery),
}
OSINT_DEFAULT = ("subdomain", "dns", "whois", "ip", "email", "ssl")


def run_osint_report(ctx: ToolContext) -> Optional[ToolResult]:
    """[59] Run a selected gathering set (tools 53-58) against one
    target and aggregate it into one unified result. One module
    failing never stops the others."""
    raw = ctx.target or ctx.ask(
        "\n[?] Enter domain, host, IP or email: ", key="target")
    raw = (raw or "").strip()
    if not raw:
        return _fail(ctx, "A target is required.")
    selection = str(ctx.options.get("modules")
                    or ctx.options.get("keyword") or "").strip()
    if ctx.interactive and not selection:
        selection = ctx.ask(
            "[?] Modules (comma list: subdomain,dns,whois,ip,email,"
            "ssl; Enter for all): ", key="modules").strip()
    names = [n.strip().lower() for n in selection.split(",") if n.strip()] \
        if selection else list(OSINT_DEFAULT)
    unknown = [n for n in names if n not in OSINT_MODULES]
    if unknown:
        return _fail(ctx, "Unknown OSINT module(s): {}. Choose from "
                          "subdomain, dns, whois, ip, email, ssl."
                     .format(", ".join(unknown)))
    # De-duplicate by slug, keep order.
    chosen, seen = [], set()
    for name in names:
        slug, func = OSINT_MODULES[name]
        if slug not in seen:
            seen.add(slug)
            chosen.append((slug, func))
    if not ctx.require_authorization(raw):
        return None
    # Domain-shaped target for the domain modules; the original
    # target for ip/email/ssl.
    try:
        _email, domain = parse_email_target(raw)
    except ValueError:
        domain = normalize_domain(raw)
    rows, findings, modules_extra = [], [], {}
    completed = 0
    for slug, func in chosen:
        module_target = domain if slug in (
            "subdomain-discovery", "dns-enum", "whois-intel") else raw
        sub_ctx = ToolContext(
            console=ctx.console, config=ctx.config, interactive=False,
            target=module_target,
            options=dict(
                {k: v for k, v in (ctx.options or {}).items()
                 if k not in ("modules", "keyword")},
                _authorization_confirmed=True))
        try:
            result = func(sub_ctx)
        except Exception as exc:  # one module never stops the rest
            result = None
            status = "error: {}".format(type(exc).__name__)
            summary = str(exc)
        else:
            status = "completed" if result is not None else "no result"
            summary = result.summary if result is not None else \
                "module produced no result for this target"
        if result is not None:
            completed += 1
            for finding in result.findings:
                tagged = dict(finding)
                tagged.setdefault("module", slug)
                findings.append(tagged)
            modules_extra[slug] = {
                "summary": result.summary,
                "rows": result.rows[:100],
                "extra": result.extra,
            }
        rows.append({"module": slug, "status": status,
                     "summary": _clean_text(summary, 300)})
    summary = ("OSINT report for {}: {}/{} module(s) completed, "
               "{} finding(s).").format(raw, completed, len(chosen),
                                        len(findings))
    return ToolResult(
        "osint-report", "OSINT Report Generator", raw, rows, summary,
        {"modules": modules_extra,
         "completed": completed, "selected": [s for s, _ in chosen]},
        findings)


# ---------------------------------------------------------------------------
# 60 - JSON / HTML Export
# ---------------------------------------------------------------------------

def _result_from_report_payload(payload, source: str) -> ToolResult:
    if isinstance(payload, dict) and (
            "results" in payload or "findings" in payload
            or "tool" in payload):
        rows = payload.get("results") or payload.get("rows") or []
        if not isinstance(rows, list):
            rows = [{"label": "results", "value": str(rows)}]
        rows = [r if isinstance(r, dict)
                else {"label": "value", "value": str(r)}
                for r in rows[:MAX_ROWS]]
        findings = payload.get("findings") or []
        if not isinstance(findings, list):
            findings = []
        return ToolResult(
            str(payload.get("tool") or "osint-export"),
            str(payload.get("title") or "ISF Report"),
            str(payload.get("target") or source), rows,
            str(payload.get("summary") or ""),
            payload.get("extra") if isinstance(
                payload.get("extra"), dict) else {},
            [f for f in findings if isinstance(f, dict)])
    if isinstance(payload, list):
        rows = [r if isinstance(r, dict)
                else {"label": "value", "value": str(r)}
                for r in payload[:MAX_ROWS]]
        return ToolResult("osint-export", "Exported Records", source,
                          rows, "{} record(s) exported.".format(len(rows)))
    if isinstance(payload, dict):
        rows = [{"label": str(k),
                 "value": json.dumps(v, default=str)[:1000]
                 if isinstance(v, (dict, list)) else str(v)}
                for k, v in list(payload.items())[:MAX_ROWS]]
        return ToolResult("osint-export", "Exported Report", source,
                          rows, "Report exported from {}.".format(source))
    raise ValueError("The input JSON must be an ISF report object, "
                     "an object or a list of records.")


def _write_export_file(path: Path, text: str) -> int:
    """Write one export file symlink-safely with mode 0600."""
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise OSError("Refusing to write through a symlink: {}".format(path))
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        data = text.encode("utf-8")
        os.write(fd, data)
        return len(data)
    finally:
        os.close(fd)


def _latest_report_file(ctx) -> Optional[Path]:
    report_dir = Path(str(ctx.config.get("report_dir")
                          or Path.home() / ".isf" / "reports"))
    if not report_dir.is_dir():
        return None
    candidates = [p for p in report_dir.glob("*.json")
                  if p.is_file() and not p.name.endswith(".evidence.json")]
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)


def run_osint_export(ctx: ToolContext) -> Optional[ToolResult]:
    """[60] Export a saved ISF report/result JSON to JSON and/or
    HTML (escaped + redacted by the core report engine).

    ``--file`` picks the input; without it the newest saved report
    in the report folder is exported. ``--mode json|html|both``
    (default both), ``--output`` a file (single format) or folder.
    """
    if ctx.options.get("from_api"):
        return _fail(ctx, "Export reads and writes local files and "
                          "is not available over the API.")
    mode = str(ctx.options.get("mode") or "both").strip().lower()
    if mode not in ("json", "html", "both"):
        return _fail(ctx, "--mode must be json, html or both.")
    file_path = ctx.options.get("file") or ctx.target
    if ctx.interactive and not file_path:
        file_path = ctx.ask(
            "\n[?] Report JSON file (Enter for newest saved report): ",
            key="file") or None
    source = None
    if file_path:
        source = Path(str(file_path)).expanduser()
    else:
        source = _latest_report_file(ctx)
        if source is None:
            return _fail(ctx, "No saved report found. Pass --file "
                              "<report.json> or save a report first.")
    text, error = _read_local_file(
        ctx, str(source), MAX_EXPORT_INPUT_BYTES, "Report")
    if text is None:
        return _fail(ctx, error)
    try:
        payload = json.loads(text)
    except ValueError:
        return _fail(ctx, "Input is not valid JSON: {}".format(source))
    try:
        result = _result_from_report_payload(payload, str(source))
    except ValueError as exc:
        return _fail(ctx, str(exc))
    formats = ("json", "html") if mode == "both" else (mode,)
    output = ctx.options.get("output")
    if ctx.interactive and not output:
        output = ctx.ask(
            "[?] Output file/folder (Enter for report folder): ",
            key="output") or None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    written = []
    try:
        for fmt in formats:
            rendered = render_json(result) if fmt == "json" \
                else render_html(result)
            if output and len(formats) == 1 and not Path(
                    str(output)).is_dir():
                destination = Path(str(output)).expanduser()
            elif output:
                destination = Path(str(output)).expanduser() / \
                    "osint-export-{}.{}".format(stamp, fmt)
            else:
                report_dir = Path(str(
                    ctx.config.get("report_dir")
                    or Path.home() / ".isf" / "reports"))
                destination = report_dir / \
                    "osint-export-{}.{}".format(stamp, fmt)
            size = _write_export_file(destination, rendered)
            written.append((fmt, str(destination), size))
    except OSError as exc:
        return _fail(ctx, "Could not write export: {}".format(exc))
    rows = [{"label": "Source", "value": str(source)},
            {"label": "Title", "value": result.title},
            {"label": "Target", "value": result.target or "-"}]
    for fmt, path, size in written:
        rows.append({"label": "{} export".format(fmt.upper()),
                     "value": "{} ({} bytes)".format(path, size)})
    summary = "Exported {} to {} file(s): {}.".format(
        source, len(written),
        ", ".join(path for _fmt, path, _size in written))
    return ToolResult(
        "osint-export", "JSON / HTML Export", str(source), rows,
        summary,
        {"exports": [{"format": fmt, "path": path, "bytes": size}
                     for fmt, path, size in written]})


PLUGINS = [
    Plugin("spiderfoot", "SpiderFoot Integration", CATEGORY,
           "Import a SpiderFoot JSON/CSV export, or run an installed "
           "SpiderFoot against an authorized target (--file / -t, "
           "--mode import|run).",
           run_spiderfoot,
           ["-t/--target", "--file", "--mode", "--authorize"],
           requires_authorization=False),
    Plugin("subdomain-discovery", "Subdomain Discovery", CATEGORY,
           "crt.sh + extended wordlist subdomains with A/AAAA/CNAME "
           "validation, wildcard detection and takeover candidate "
           "signals.",
           run_subdomain_discovery,
           ["-t/--target", "--wordlist", "--allow-private"],
           requires_authorization=True),
    Plugin("dns-enum", "DNS Enumeration", CATEGORY,
           "A/AAAA/MX/NS/TXT/SOA/CAA/SRV records, SPF/DMARC/DKIM "
           "analysis and an AXFR check on the zone's own nameservers.",
           run_dns_enum, ["-t/--target"], requires_authorization=True),
    Plugin("whois-intel", "WHOIS Intelligence", CATEGORY,
           "Registrar, status, nameservers, domain age, expiry "
           "countdown and recently-registered signal.",
           run_whois_intel, ["-t/--target"], requires_authorization=True),
    Plugin("ip-intel", "IP Intelligence", CATEGORY,
           "Host resolution, reverse DNS, ASN/geo/hosting per "
           "address; non-public addresses are never geolocated.",
           run_ip_intel, ["-t/--target"], requires_authorization=True),
    Plugin("email-intel", "Email Intelligence", CATEGORY,
           "Email/domain mail posture: MX, SPF, DMARC, disposable "
           "and role-account signals, Gravatar existence.",
           run_email_intel, ["-t/--target"], requires_authorization=True),
    Plugin("ssl-discovery", "SSL Certificate Discovery", CATEGORY,
           "Certificate chain, SANs, issuer, expiry, TLS version/"
           "cipher, legacy-TLS and CT-log discovery (--port).",
           run_ssl_discovery,
           ["-t/--target", "--port", "--allow-private"],
           requires_authorization=True),
    Plugin("osint-report", "OSINT Report Generator", CATEGORY,
           "Run tools 53-58 (or a --modules subset) against one "
           "target and aggregate one unified report.",
           run_osint_report,
           ["-t/--target", "--modules", "--allow-private", "--port"],
           requires_authorization=True),
    Plugin("osint-export", "JSON / HTML Export", CATEGORY,
           "Export a saved ISF report JSON (--file, or newest saved "
           "report) to JSON/HTML with escaping and redaction "
           "(--mode, --output).",
           run_osint_export,
           ["-t/--target", "--file", "--mode", "--output"],
           requires_authorization=False),
]
