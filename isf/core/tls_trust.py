"""Verified TLS trust configuration shared by ISF Option 17.

Option 17 historically used two different trust stores: the direct
TLS probe used OpenSSL's compiled-in default paths through
``ssl.create_default_context()``, while every HTTP request (passive
discovery, baseline creation and active path checks) used the
``requests``/urllib3 default, which is the certifi bundle unless the
environment overrides it.  On Kali NetHunter Rootless, Termux and
other Android ARM64 environments the OpenSSL default CA file often
does not exist at the compiled-in location (for example
``/etc/ssl/certs/ca-certificates.crt`` inside a rootless chroot that
has no ``ca-certificates`` package, or a Termux ``$PREFIX`` layout),
so a perfectly valid certificate failed verification in one stage
while the other stage succeeded -- or the reverse when
``REQUESTS_CA_BUNDLE``/``SSL_CERT_FILE`` pointed at a stale path.

This module resolves ONE CA bundle file and uses it for both the
direct TLS probe and the HTTP session, so every Option 17 stage
verifies against the same trust store.  Verification is never
disabled: there is no ``verify=False`` path here, hostname checking
stays on, and a missing or unreadable explicitly configured bundle
fails closed with a clear :class:`CABundleError` instead of silently
falling back to an unverified connection.
"""

from __future__ import annotations

import os
import ssl
from dataclasses import dataclass
from typing import Any, Mapping, Optional

#: Environment variables that explicitly configure a CA bundle, in
#: precedence order.  ``REQUESTS_CA_BUNDLE``/``CURL_CA_BUNDLE`` are
#: the requests/cURL conventions; ``SSL_CERT_FILE`` is OpenSSL's.
CA_BUNDLE_ENV_VARS = ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE")


class CABundleError(OSError):
    """The configured CA bundle is missing, unreadable or invalid.

    Subclasses ``OSError`` because that is what ``requests`` raises
    for a missing bundle (``IOError: Could not find a suitable TLS
    CA certificate bundle``) -- callers that already handle
    ``OSError`` keep failing closed.  ``code`` is the stable
    machine-readable classification used in Option 17 reports.
    """

    def __init__(
        self,
        message: str,
        *,
        code: str = "TLS_CA_BUNDLE_MISSING",
        reason: str = "ca_bundle_missing",
        path: str = "",
        source: str = "",
    ) -> None:
        super().__init__(message)
        self.code = code
        self.reason = reason
        self.path = path
        self.source = source


@dataclass(frozen=True)
class CABundleInfo:
    """The resolved CA bundle file and where it came from."""

    path: str
    source: str

    def as_dict(self) -> dict[str, str]:
        return {"path": self.path, "source": self.source}


def _bundle_is_usable(path: str) -> bool:
    """True when ``path`` is a readable, parseable CA bundle file."""
    if not path or not os.path.isfile(path):
        return False
    try:
        if os.path.getsize(path) <= 0:
            return False
    except OSError:
        return False
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.load_verify_locations(cafile=path)
    except (OSError, ssl.SSLError, ValueError):
        return False
    return True


def _validate_explicit_bundle(path: str, source: str) -> CABundleInfo:
    """Validate an explicitly configured bundle; never fall back."""
    if not os.path.isfile(path):
        raise CABundleError(
            "TLS CA certificate bundle not found: {} (configured via {}). "
            "Fix the path or install a CA bundle; TLS verification was "
            "not disabled.".format(path, source),
            code="TLS_CA_BUNDLE_MISSING",
            reason="ca_bundle_missing",
            path=path,
            source=source,
        )
    if not _bundle_is_usable(path):
        raise CABundleError(
            "TLS CA certificate bundle is empty, unreadable or invalid: "
            "{} (configured via {}). Replace it with a valid PEM CA "
            "bundle; TLS verification was not disabled.".format(path, source),
            code="TLS_CA_BUNDLE_INVALID",
            reason="ca_bundle_invalid",
            path=path,
            source=source,
        )
    return CABundleInfo(path=path, source=source)


def _certifi_path() -> Optional[str]:
    """The certifi bundle path, or None when certifi is unavailable."""
    try:
        import certifi
    except ImportError:
        return None
    try:
        return str(certifi.where())
    except Exception:
        return None


def _candidate_bundles(
    environ: Mapping[str, str],
) -> list[tuple[str, str]]:
    """Default CA bundle candidates, most platform-specific first.

    Covers Termux (``$PREFIX/etc/tls/cert.pem``), Kali NetHunter
    Rootless / standard Linux (``/etc/ssl/certs/ca-certificates.crt``),
    Arch Linux (``/etc/ssl/certs/ca-certificates.crt`` via
    ``ca-certificates-utils``, or ``/etc/ca-certificates/extracted/
    tls-ca-bundle.pem``) and finally the certifi bundle that ships
    with ``requests`` on every platform, including Android ARM64.
    """
    candidates: list[tuple[str, str]] = []
    prefix = str(environ.get("PREFIX") or "").strip()
    if prefix:
        candidates.append(
            (os.path.join(prefix, "etc", "tls", "cert.pem"), "termux-prefix")
        )
        candidates.append(
            (
                os.path.join(
                    prefix, "etc", "ssl", "certs", "ca-certificates.crt"
                ),
                "termux-prefix",
            )
        )
    try:
        defaults = ssl.get_default_verify_paths()
    except Exception:
        defaults = None
    if defaults is not None:
        if defaults.cafile:
            candidates.append((str(defaults.cafile), "openssl-default"))
        if defaults.openssl_cafile:
            candidates.append(
                (str(defaults.openssl_cafile), "openssl-default")
            )
    candidates.extend(
        [
            (
                "/data/data/com.termux/files/usr/etc/tls/cert.pem",
                "termux",
            ),
            ("/etc/ssl/certs/ca-certificates.crt", "system"),
            (
                "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
                "system",
            ),
            ("/etc/pki/tls/certs/ca-bundle.crt", "system"),
            ("/etc/ssl/cert.pem", "system"),
        ]
    )
    certifi_bundle = _certifi_path()
    if certifi_bundle:
        candidates.append((certifi_bundle, "certifi"))
    # De-duplicate while preserving order.
    seen: set[str] = set()
    unique: list[tuple[str, str]] = []
    for path, source in candidates:
        if path and path not in seen:
            seen.add(path)
            unique.append((path, source))
    return unique


def resolve_ca_bundle(
    explicit_path: Optional[str] = None,
    *,
    environ: Optional[Mapping[str, str]] = None,
) -> CABundleInfo:
    """Resolve the single CA bundle Option 17 verifies against.

    Precedence: an explicit path (``--cafile``), then
    ``REQUESTS_CA_BUNDLE`` / ``CURL_CA_BUNDLE`` / ``SSL_CERT_FILE``,
    then the platform default locations, then certifi.  An
    explicitly configured bundle that is missing or invalid raises
    :class:`CABundleError` -- it is never silently ignored, because
    ignoring it would drop a custom/private CA the user configured.
    A missing *default* system bundle (the NetHunter Rootless /
    Termux case) falls through to the next trusted bundle, ending
    at certifi, so valid public certificates still verify.
    """
    env: Mapping[str, str] = os.environ if environ is None else environ
    if explicit_path:
        return _validate_explicit_bundle(str(explicit_path), "--cafile")
    for name in CA_BUNDLE_ENV_VARS:
        value = str(env.get(name) or "").strip()
        if value:
            return _validate_explicit_bundle(value, name)
    for path, source in _candidate_bundles(env):
        if _bundle_is_usable(path):
            return CABundleInfo(path=path, source=source)
    raise CABundleError(
        "No usable TLS CA certificate bundle was found on this device. "
        "Install ca-certificates (Kali/Arch: the ca-certificates "
        "package; Termux: pkg install ca-certificates) or reinstall "
        "ISF's Python dependencies so certifi is available. TLS "
        "verification was not disabled.",
        code="TLS_CA_BUNDLE_MISSING",
        reason="ca_bundle_missing",
    )


def create_verified_tls_context(
    ca_bundle: Optional[str] = None,
    *,
    environ: Optional[Mapping[str, str]] = None,
) -> tuple[ssl.SSLContext, CABundleInfo]:
    """A client TLS context with verification and hostname checks on.

    Returns ``(context, bundle_info)``.  Raises
    :class:`CABundleError` when no usable bundle exists; it never
    returns an unverified context.
    """
    info = resolve_ca_bundle(ca_bundle, environ=environ)
    context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH, cafile=info.path
    )
    # create_default_context already sets both; assert the invariant
    # explicitly so a future refactor cannot weaken it silently.
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    if context.minimum_version < ssl.TLSVersion.TLSv1_2:
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context, info


def configure_session_tls(
    session: Any,
    ca_bundle: Optional[str] = None,
    *,
    environ: Optional[Mapping[str, str]] = None,
) -> CABundleInfo:
    """Pin an HTTP session to the resolved CA bundle.

    ``session.verify`` becomes the bundle path, so ``requests`` and
    the pinned-IP adapter verify with exactly the same trust store
    as the direct TLS probe.  A session that arrived with
    ``verify=False`` is re-secured (never honoured), an explicit
    string bundle is validated and kept, and a missing/invalid
    bundle raises :class:`CABundleError` before any request is made
    instead of crashing mid-baseline with a raw ``OSError``.
    """
    if ca_bundle:
        info = resolve_ca_bundle(ca_bundle, environ=environ)
    else:
        current = getattr(session, "verify", True)
        if isinstance(current, str) and current.strip():
            info = _validate_explicit_bundle(current.strip(), "session.verify")
        else:
            # True / None / False / anything else: resolve a real
            # bundle.  In particular verify=False is replaced, never
            # propagated into Option 17 requests.
            info = resolve_ca_bundle(environ=environ)
    session.verify = info.path
    return info
