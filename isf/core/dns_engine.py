"""Shared DNS resolution engine for ISF.

One reliable query path for every DNS consumer (DNS Lookup, DNS
Enumeration, WHOIS server resolution): each nameserver gets a small
per-attempt timeout inside the caller's total budget, so a stalled
first resolver can never starve the fallback resolvers. System
nameservers are tried first, then the public fallback resolvers
(8.8.8.8, 1.1.1.1) — also when a system resolver exists but times
out, which is the normal failure shape on Kali NetHunter rootless.
Timeout / network / SERVFAIL outcomes get a limited retry with
exponential backoff, and a UDP failure is retried once over TCP 53.

Every outcome is classified (SUCCESS, NO_DATA, NXDOMAIN, TIMEOUT,
SERVFAIL, REFUSED, NETWORK_ERROR, UNKNOWN) so callers can report a
timeout as "not checked" instead of a missing record. Scope checks
stay with the callers, which know whether a name is a target name.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

try:
    import dns.exception
    import dns.resolver
except ImportError:  # dnspython is optional at runtime
    dns = None

#: Public fallback resolvers (Google, Cloudflare). No root needed.
PUBLIC_NAMESERVERS = ("8.8.8.8", "1.1.1.1")

STATUS_SUCCESS = "SUCCESS"
STATUS_PARTIAL = "PARTIAL"
STATUS_NO_DATA = "NO_DATA"
STATUS_TIMEOUT = "TIMEOUT"
STATUS_NXDOMAIN = "NXDOMAIN"
STATUS_SERVFAIL = "SERVFAIL"
STATUS_REFUSED = "REFUSED"
STATUS_NETWORK_ERROR = "NETWORK_ERROR"
STATUS_UNKNOWN = "UNKNOWN"

#: Statuses that mean the query was answered (record present or not).
ANSWERED_STATUSES = frozenset(
    {STATUS_SUCCESS, STATUS_NO_DATA, STATUS_NXDOMAIN})
#: Statuses worth another attempt on another resolver / transport.
RETRYABLE_STATUSES = frozenset(
    {STATUS_TIMEOUT, STATUS_SERVFAIL, STATUS_NETWORK_ERROR})

_LEGACY_STATUS = {
    STATUS_SUCCESS: "ok",
    STATUS_NO_DATA: "no-data",
    STATUS_NXDOMAIN: "nxdomain",
}


@dataclass
class DnsResult:
    """Structured outcome of one DNS query."""

    name: str
    rtype: str
    status: str
    values: list = field(default_factory=list)
    resolver: str = ""
    response_ms: float = 0.0
    attempts: int = 0
    retries: int = 0
    error: str = ""
    transport: str = "udp"

    @property
    def answered(self) -> bool:
        return self.status in ANSWERED_STATUSES

    def legacy_status(self) -> str:
        """Backward-compatible status string for older callers."""
        if self.status in _LEGACY_STATUS:
            return _LEGACY_STATUS[self.status]
        return "error: {}".format(self.status)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "query_type": self.rtype,
            "status": self.status,
            "values": list(self.values),
            "resolver": self.resolver,
            "response_ms": round(self.response_ms, 1),
            "attempts": self.attempts,
            "retries": self.retries,
            "transport": self.transport,
            "error": self.error,
        }


def normalize_status(status) -> str:
    """Map legacy status strings (ok/no-data/...) to engine statuses."""
    text = str(status or "").strip()
    upper = text.upper().replace("-", "_").replace(" ", "_")
    if upper in (STATUS_SUCCESS, STATUS_PARTIAL, STATUS_NO_DATA,
                 STATUS_TIMEOUT, STATUS_NXDOMAIN, STATUS_SERVFAIL,
                 STATUS_REFUSED, STATUS_NETWORK_ERROR, STATUS_UNKNOWN,
                 "SCOPE_BLOCKED"):
        return upper
    if text == "ok":
        return STATUS_SUCCESS
    if text == "no-data":
        return STATUS_NO_DATA
    if text == "nxdomain":
        return STATUS_NXDOMAIN
    if text.startswith("error:"):
        inner = text.split(":", 1)[1].strip().upper()
        if inner in (STATUS_TIMEOUT, STATUS_SERVFAIL, STATUS_REFUSED,
                     STATUS_NETWORK_ERROR, STATUS_UNKNOWN):
            return inner
        if "TIMEOUT" in inner or "LIFETIME" in inner:
            return STATUS_TIMEOUT
        return STATUS_UNKNOWN
    if text == "scope-blocked":
        return "SCOPE_BLOCKED"
    return STATUS_UNKNOWN


def overall_status(results) -> str:
    """Combine per-query results: PARTIAL when some answered and
    some failed, otherwise the single shared outcome.

    Labels stay exact: all-scope-blocked is ``SCOPE_BLOCKED``
    (never UNKNOWN), all-NXDOMAIN is ``NXDOMAIN`` (the name does
    not exist — an answered outcome, not a failure), and a
    scope block outranks other failures when nothing answered.
    """
    statuses = [normalize_status(getattr(r, "status", r))
                for r in (results or [])]
    if not statuses:
        return STATUS_UNKNOWN
    answered = [s for s in statuses if s in ANSWERED_STATUSES]
    failed = [s for s in statuses if s not in ANSWERED_STATUSES]
    if answered and failed:
        return STATUS_PARTIAL
    if failed:
        if "SCOPE_BLOCKED" in failed:
            return "SCOPE_BLOCKED"
        return failed[0]
    if STATUS_SUCCESS in statuses:
        return STATUS_SUCCESS
    if all(s == STATUS_NXDOMAIN for s in statuses):
        return STATUS_NXDOMAIN
    return statuses[0]


def system_nameservers() -> list:
    """Configured system nameservers, or [] when none can be read
    (the Termux / NetHunter rootless state: no /etc/resolv.conf)."""
    if dns is None:
        return []
    try:
        resolver = dns.resolver.Resolver()
        return [str(ns) for ns in (resolver.nameservers or [])]
    except Exception:
        return []


def _extract_values(answers, rtype: str) -> list:
    values = []
    for answer in answers or []:
        if isinstance(answer, str):
            values.append(answer.strip().strip('"').rstrip(".")
                          if rtype in ("NS", "CNAME", "PTR")
                          else answer.strip().strip('"'))
            continue
        strings = getattr(answer, "strings", None)
        if strings:
            value = b"".join(strings).decode("utf-8", "replace")
        else:
            value = answer.to_text().strip().strip('"')
        if rtype in ("NS", "CNAME", "PTR"):
            value = value.rstrip(".")
        values.append(value)
    return values


def _classify_exception(exc) -> str:
    """Classify one dnspython/socket failure into an engine status."""
    if dns is not None:
        if isinstance(exc, dns.resolver.NXDOMAIN):
            return STATUS_NXDOMAIN
        if isinstance(exc, dns.resolver.NoAnswer):
            return STATUS_NO_DATA
        if isinstance(exc, dns.exception.Timeout):
            return STATUS_TIMEOUT
    parts = [type(exc).__name__, str(exc)]
    errors = getattr(exc, "errors", None)
    if not errors:
        errors = (getattr(exc, "kwargs", None) or {}).get("errors")
    for entry in errors or []:
        # NoNameservers carries [(nameserver, error), ...]; the
        # error text/object names the rcode (SERVFAIL, REFUSED...).
        parts.append(str(entry))
    text = " ".join(parts).upper()
    if "NXDOMAIN" in text:
        return STATUS_NXDOMAIN
    if "NOANSWER" in text or "NO ANSWER" in text:
        return STATUS_NO_DATA
    if "SERVFAIL" in text:
        return STATUS_SERVFAIL
    if "REFUSED" in text:
        return STATUS_REFUSED
    if "TIMEOUT" in text or "TIMED OUT" in text:
        return STATUS_TIMEOUT
    if isinstance(exc, OSError):
        return STATUS_NETWORK_ERROR
    if dns is not None and isinstance(exc, dns.resolver.NoNameservers):
        return STATUS_NETWORK_ERROR
    return STATUS_UNKNOWN


def _resolve_once(nameserver, name, rtype, attempt_timeout, tcp=False):
    """One query against one nameserver; returns the answer iterable.

    This is the single network seam of the engine (mocked in tests).
    Per-attempt timeout and lifetime are the same small value, so one
    stalled nameserver costs at most ``attempt_timeout`` seconds.
    """
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [nameserver]
    resolver.timeout = attempt_timeout
    resolver.lifetime = attempt_timeout
    return resolver.resolve(name, rtype, tcp=tcp)


def query_dns(name, rtype, timeout=10.0, nameservers=None,
              retries=1, backoff=0.25, tcp_fallback=True,
              resolver=None, sleep=time.sleep) -> DnsResult:
    """Query one record type with resolver fallback and retries.

    ``timeout`` is the total budget for the whole query. Nameserver
    order: explicit ``nameservers`` when given, else the system
    nameservers followed by the public fallback resolvers. A
    ``resolver`` object may be passed for backward compatibility: a
    real dnspython resolver contributes its nameservers to the
    fallback chain, any other object with ``resolve()`` is used
    directly for a single classified attempt.
    """
    rtype = str(rtype).upper()
    started = time.monotonic()
    budget = max(0.5, float(timeout or 10.0))
    deadline = started + budget

    def finish(status, values=None, server="", attempts=0, error="",
               transport="udp"):
        return DnsResult(
            name=name, rtype=rtype, status=status,
            values=list(values or []), resolver=server,
            response_ms=(time.monotonic() - started) * 1000.0,
            attempts=attempts, retries=max(0, attempts - 1),
            error=error, transport=transport)

    if dns is None and resolver is None:
        return finish(STATUS_UNKNOWN,
                      error="dnspython is not installed")

    # Compatibility seam: a foreign resolver object (test doubles and
    # older callers) is used as-is, with classified outcomes.
    if resolver is not None and not (
            dns is not None
            and isinstance(resolver, dns.resolver.Resolver)):
        server = ""
        ns_list = getattr(resolver, "nameservers", None) or []
        if ns_list:
            server = str(ns_list[0])
        try:
            answers = resolver.resolve(name, rtype)
        except Exception as exc:
            return finish(_classify_exception(exc), server=server,
                          attempts=1,
                          error="{}: {}".format(type(exc).__name__, exc))
        values = _extract_values(answers, rtype)
        return finish(STATUS_SUCCESS if values else STATUS_NO_DATA,
                      values, server=server, attempts=1)

    if nameservers is not None:
        chain = [str(ns) for ns in nameservers if ns]
    else:
        chain = []
        if resolver is not None:
            chain.extend(str(ns) for ns in
                         (getattr(resolver, "nameservers", None) or []))
        else:
            chain.extend(system_nameservers())
        for ns in PUBLIC_NAMESERVERS:
            if ns not in chain:
                chain.append(ns)
    if not chain:
        chain = list(PUBLIC_NAMESERVERS)

    # Budget allocation: every planned stage (each nameserver in
    # each round, plus the TCP fallback) reserves a weighted slice
    # of the remaining budget, recomputed before each attempt
    # (first round and TCP weight 2, retry rounds weight 1). A long
    # chain (system + public resolvers, retry round, TCP) therefore
    # cannot starve the later stages: early attempts shrink to fit
    # their slice instead of consuming budget/3 each, the TCP stage
    # is always reached when the UDP stages fail retryably, and the
    # total stays inside the configured budget (a 0.05s floor per
    # stage is the only slack, for very small budgets).
    rounds = max(0, int(retries)) + 1
    backoff_reserve = min(
        sum(backoff * (2 ** i) for i in range(rounds - 1)),
        budget * 0.1)
    stage_weights = []
    for round_index in range(rounds):
        stage_weights.extend(
            [2.0 if round_index == 0 else 1.0] * len(chain))
    if tcp_fallback:
        stage_weights.append(2.0)

    def attempt_slice():
        usable = deadline - time.monotonic() - backoff_reserve
        weight = stage_weights.pop(0) if stage_weights else 1.0
        total_weight = weight + sum(stage_weights)
        return max(0.05, min(2.0, usable * weight / total_weight))

    attempts = 0
    last_status = STATUS_UNKNOWN
    last_error = ""
    last_server = ""
    for round_index in range(rounds):
        for server in chain:
            slice_seconds = attempt_slice()
            attempts += 1
            last_server = server
            try:
                answers = _resolve_once(
                    server, name, rtype, slice_seconds)
            except Exception as exc:
                last_status = _classify_exception(exc)
                last_error = "{}: {}".format(type(exc).__name__, exc)
                if last_status in ANSWERED_STATUSES:
                    return finish(last_status, server=server,
                                  attempts=attempts, error=last_error)
                # REFUSED: another resolver may still answer; keep
                # going through the chain but never retry REFUSED
                # (handled by the round check below).
                continue
            values = _extract_values(answers, rtype)
            return finish(
                STATUS_SUCCESS if values else STATUS_NO_DATA,
                values, server=server, attempts=attempts)
        # Whole chain failed this round.
        if last_status not in RETRYABLE_STATUSES:
            break
        if round_index + 1 < rounds:
            wait = min(backoff * (2 ** round_index), backoff_reserve)
            backoff_reserve -= wait
            if wait > 0:
                sleep(wait)

    # UDP path exhausted: one TCP 53 attempt (some networks block or
    # throttle UDP 53 while TCP 53 works). Its slice was reserved
    # from the start, so it runs even after a long UDP chain.
    if tcp_fallback and last_status in RETRYABLE_STATUSES:
        server = chain[-1]
        attempts += 1
        try:
            answers = _resolve_once(
                server, name, rtype, attempt_slice(), tcp=True)
        except Exception as exc:
            status = _classify_exception(exc)
            if status in ANSWERED_STATUSES:
                return finish(status, server=server,
                              attempts=attempts, transport="tcp",
                              error="{}: {}".format(
                                  type(exc).__name__, exc))
            return finish(last_status, server=last_server,
                          attempts=attempts, error=last_error)
        values = _extract_values(answers, rtype)
        return finish(
            STATUS_SUCCESS if values else STATUS_NO_DATA,
            values, server=server, attempts=attempts,
            transport="tcp")
    return finish(last_status, server=last_server, attempts=attempts,
                  error=last_error)


def reverse_name(ip: str) -> Optional[str]:
    """PTR query name for an IPv4/IPv6 address, or None."""
    import ipaddress

    try:
        return ipaddress.ip_address(str(ip).strip()).reverse_pointer
    except ValueError:
        return None
