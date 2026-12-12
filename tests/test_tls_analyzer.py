"""Batch 9: Professional TLS & SSL Security Analyzer (tool 19).

Real local TLS fixtures (certificates generated in-test with
``cryptography`` when available; those tests skip cleanly without
it) plus pure classification tests for the cases a local OpenSSL
cannot serve (SSLv2/SSLv3, expired intermediates, verdict logic).
All servers bind loopback on ephemeral ports; no external network.
"""

import ipaddress
import json
import socket
import ssl
import threading
import warnings
from datetime import datetime, timedelta, timezone

import pytest

from isf.core.report import (
    render_evidence,
    render_html,
    render_json,
    render_pdf,
    render_sarif,
    render_txt,
)
from isf.core.utils import DNSResolutionError
from isf.plugins import web
from isf.plugins.web import (
    _certificate_summary,
    _classify_handshake_error,
    _expiry_warning,
    _tls_verdicts,
    analyze_certificate_chain,
    analyze_cipher,
    analyze_tls_target,
    openssl_capabilities,
    parse_certificate_der,
    parse_tls_target,
    probe_tls_protocol,
    run_ssl_info,
)
from tests.conftest import make_ctx

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID
    _HAS_CRYPTOGRAPHY = True
except ImportError:  # pure classification tests still run
    x509 = hashes = serialization = ec = rsa = NameOID = None
    _HAS_CRYPTOGRAPHY = False

needs_cryptography = pytest.mark.skipif(
    not _HAS_CRYPTOGRAPHY,
    reason="real TLS fixtures need cryptography (test-only)")

warnings.filterwarnings("ignore", category=DeprecationWarning)

_KEYS = {}


def _key(kind="ec"):
    if kind not in _KEYS:
        if kind == "rsa":
            _KEYS[kind] = rsa.generate_private_key(
                public_exponent=65537, key_size=2048)
        elif kind == "rsa1024":
            _KEYS[kind] = rsa.generate_private_key(
                public_exponent=65537, key_size=1024)
        else:
            _KEYS[kind] = ec.generate_private_key(ec.SECP256R1())
    return _KEYS[kind]


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME,
                                         "ISF Test")])


def _cert(cn="localhost", issuer_cn=None, subject_key=None, issuer_key=None,
          sans_dns=(), sans_ip=("127.0.0.1",), days_before=1, days_after=90,
          is_ca=False, hash_alg=None):
    subject_key = subject_key or _key("ec")
    issuer_key = issuer_key or subject_key
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(issuer_cn or cn))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=days_before))
        .not_valid_after(now + timedelta(days=days_after))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None),
                       critical=True))
    alt = [x509.DNSName(name) for name in sans_dns] + [
        x509.IPAddress(ipaddress.ip_address(ip)) for ip in sans_ip]
    if alt:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(alt), critical=False)
    return builder.sign(issuer_key, hash_alg or hashes.SHA256())


def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def _key_pem(key):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption())


class TLSServer:
    """Loopback TLS server handling sequential probe handshakes."""

    def __init__(self, tmp_path, certs, key, min_version=None,
                 max_version=None, ciphers=None, alpn=None,
                 sni_context=None, host="127.0.0.1"):
        cert_file = tmp_path / "cert.pem"
        key_file = tmp_path / "key.pem"
        cert_file.write_bytes(b"".join(_pem(c) for c in certs))
        key_file.write_bytes(_key_pem(key))
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(cert_file), str(key_file))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            if min_version is not None:
                self.context.minimum_version = min_version
            if max_version is not None:
                self.context.maximum_version = max_version
        if ciphers:
            self.context.set_ciphers(ciphers)
        if alpn:
            self.context.set_alpn_protocols(alpn)
        if sni_context is not None:
            def _sni(sslobj, server_name, _ctx):
                if server_name == "example.test":
                    sslobj.context = sni_context
            self.context.sni_callback = _sni
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.listener = socket.socket(family)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((host, 0))
        self.listener.listen(16)
        self.listener.settimeout(0.25)
        self.port = self.listener.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        while not self._stop.is_set():
            try:
                raw, _addr = self.listener.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(raw,),
                             daemon=True).start()

    def _handle(self, raw):
        try:
            raw.settimeout(5)
            with self.context.wrap_socket(raw, server_side=True) as secure:
                try:
                    secure.recv(1)
                except (ssl.SSLError, OSError):
                    pass
        except (ssl.SSLError, OSError):
            try:
                raw.close()
            except OSError:
                pass

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self.listener.close()
        return False


def _run(monkeypatch, host, port, resolve_ip="127.0.0.1"):
    monkeypatch.setattr(
        web, "resolve_and_validate_host",
        lambda h, allow_private=False, timeout=5.0: (h, [resolve_ip]))
    return run_ssl_info(make_ctx(
        target="{}:{}".format(host, port),
        options={"allow_private": True}, timeout=5))


def _protocol(result, label):
    for entry in result.extra["protocols"]:
        if entry["protocol"] == label:
            return entry
    raise AssertionError(label)


# --- 20: input normalization -------------------------------------------------

def test_parse_tls_target_forms():
    assert parse_tls_target("example.com") == ("example.com", 443)
    assert parse_tls_target("https://example.com:8443/path?q=1") == \
        ("example.com", 8443)
    assert parse_tls_target("https://example.com/path") == \
        ("example.com", 443)
    assert parse_tls_target("example.com:8443") == ("example.com", 8443)
    assert parse_tls_target("192.0.2.10:443") == ("192.0.2.10", 443)
    assert parse_tls_target("[2001:db8::1]:8443") == ("2001:db8::1", 8443)
    assert parse_tls_target("2001:db8::1") == ("2001:db8::1", 443)
    assert parse_tls_target("EXAMPLE.com.") == ("example.com", 443)
    assert parse_tls_target("example.com:8443", option_port=9443) == \
        ("example.com", 9443)
    for bad in ("", "example.com:0", "example.com:99999",
                "example.com:notaport", "ftp://example.com",
                "exa mple.com"):
        with pytest.raises(ValueError):
            parse_tls_target(bad)


# --- cipher classification (pure) ---------------------------------------------

def test_analyze_cipher_strong_weak_and_unknown():
    gcm = analyze_cipher("ECDHE-RSA-AES128-GCM-SHA256", "TLS 1.2", 128)
    assert gcm["assessment"] == "STRONG"
    assert gcm["key_exchange"] == "ECDHE"
    assert gcm["forward_secrecy"] is True
    assert gcm["cipher_hash"] == "SHA256" and gcm["hash_role"] == "PRF"

    chacha = analyze_cipher("ECDHE-ECDSA-CHACHA20-POLY1305", "TLS 1.2", 256)
    assert chacha["assessment"] == "STRONG"
    assert chacha["encryption"] == "ChaCha20"

    tls13 = analyze_cipher("TLS_CHACHA20_POLY1305_SHA256", "TLS 1.3", 256)
    assert tls13["assessment"] == "STRONG"
    assert tls13["hash_role"] == "HKDF"
    assert tls13["forward_secrecy"] is True

    cbc = analyze_cipher("ECDHE-RSA-AES256-SHA384", "TLS 1.2", 256)
    assert cbc["mode"] == "CBC" and cbc["hash_role"] == "MAC"
    assert cbc["assessment"] == "ACCEPTABLE"

    for name in ("AES128-SHA", "RC4-SHA", "DES-CBC3-SHA", "NULL-SHA",
                 "EXP-RC4-MD5", "ADH-AES128-SHA", "ECDHE-RSA-DES-CBC-SHA"):
        weak = analyze_cipher(name, "TLS 1.2", 128)
        assert weak["assessment"] == "WEAK", name
        assert weak["weak_flags"], name
    rsa_kx = analyze_cipher("AES256-SHA256", "TLS 1.2", 256)
    assert "rsa_key_exchange_no_forward_secrecy" in rsa_kx["weak_flags"]
    assert rsa_kx["forward_secrecy"] is False

    unknown = analyze_cipher("SOMETHING-ELSE", "TLS 1.2")
    assert unknown["assessment"] == "INCONCLUSIVE"
    assert analyze_cipher(None)["assessment"] == "INCONCLUSIVE"


def test_expiry_warning_bands():
    assert _expiry_warning("expired", -1) == "expired"
    assert _expiry_warning("valid", 7) == "expires within 7 days"
    assert _expiry_warning("valid", 15) == "expires within 15 days"
    assert _expiry_warning("valid", 30) == "expires within 30 days"
    assert _expiry_warning("valid", 31) == "none"


def test_handshake_error_classification():
    assert _classify_handshake_error(
        ssl.SSLError("tlsv1 alert protocol version"))[0] == "REJECTED"
    assert _classify_handshake_error(
        ssl.SSLError("no shared cipher"))[0] == "REJECTED"
    assert _classify_handshake_error(socket.timeout("slow"))[0] == \
        "INCONCLUSIVE"
    assert _classify_handshake_error(
        ConnectionResetError("reset"))[0] == "INCONCLUSIVE"
    assert _classify_handshake_error(
        ssl.SSLError("unexpected eof"))[0] == "INCONCLUSIVE"


def _proto(label, status, cipher=None):
    return {"protocol": label, "status": status, "legacy": label in
            ("SSLv2", "SSLv3", "TLS 1.0", "TLS 1.1"), "cipher": cipher,
            "cipher_analysis": analyze_cipher(cipher[0], label, cipher[2])
            if cipher else None}


def _valid_cert():
    return {"date_status": "valid", "days_remaining": 90,
            "hostname_matched": True}


def test_verdicts_judged_independently():
    # Valid certificate + legacy enabled: protocol verdict wins,
    # certificate verdict stays VALID (neither substitutes).
    protocols = [_proto("SSLv2", "NOT TESTABLE"),
                 _proto("SSLv3", "NOT TESTABLE"),
                 _proto("TLS 1.0", "SUPPORTED",
                        ("ECDHE-RSA-AES256-SHA", "TLSv1", 256)),
                 _proto("TLS 1.1", "REJECTED"),
                 _proto("TLS 1.2", "SUPPORTED"),
                 _proto("TLS 1.3", "SUPPORTED")]
    verdicts = _tls_verdicts(_valid_cert(), protocols, [], {}, "verified")
    assert verdicts["certificate_verdict"] == "CERTIFICATE VALID"
    assert verdicts["protocol_verdict"] == "LEGACY TLS ENABLED"
    assert verdicts["verdict"] == "LEGACY TLS ENABLED"
    assert verdicts["not_testable_protocols"] == ["SSLv2", "SSLv3"]

    # TLS 1.3 supported but legacy untested/inconclusive is never
    # reported as legacy disabled or secure.
    protocols[2] = _proto("TLS 1.0", "INCONCLUSIVE")
    protocols[3] = _proto("TLS 1.1", "INCONCLUSIVE")
    verdicts = _tls_verdicts(_valid_cert(), protocols, [], {}, "verified")
    assert verdicts["protocol_verdict"] == "INCONCLUSIVE"
    assert verdicts["verdict"] == "INCONCLUSIVE"

    # Legacy tested + rejected, modern supported, valid cert.
    protocols[2] = _proto("TLS 1.0", "REJECTED")
    protocols[3] = _proto("TLS 1.1", "REJECTED")
    verdicts = _tls_verdicts(_valid_cert(), protocols, [], {}, "verified")
    assert verdicts["verdict"] == "SECURE CONFIGURATION OBSERVED"

    # Expiring / expired / mismatch / trust precedence.
    cert = dict(_valid_cert(), days_remaining=10)
    assert _tls_verdicts(cert, protocols, [], {},
                         "verified")["certificate_verdict"] == \
        "CERTIFICATE EXPIRING"
    cert = dict(_valid_cert(), date_status="expired", days_remaining=-3)
    assert _tls_verdicts(cert, protocols, [], {},
                         "failed")["verdict"] == "CERTIFICATE EXPIRED"
    cert = dict(_valid_cert(), hostname_matched=False)
    assert _tls_verdicts(cert, protocols, [], {},
                         "verified")["verdict"] == "HOSTNAME MISMATCH"
    assert _tls_verdicts(_valid_cert(), protocols, [], {},
                         "failed")["verdict"] == \
        "TRUST VERIFICATION FAILED"


def test_chain_analysis_synthetic():
    leaf = {"role": "leaf", "subject": "CN=example.com",
            "subject_cn": "example.com", "issuer": "CN=Inter CA",
            "issuer_cn": "Inter CA", "not_after": "2030-01-01T00:00:00+00:00"}
    inter = {"role": "intermediate", "subject": "CN=Inter CA",
             "subject_cn": "Inter CA", "issuer": "CN=Root CA",
             "issuer_cn": "Root CA",
             "not_after": "2020-01-01T00:00:00+00:00"}
    root = {"role": "root", "subject": "CN=Root CA",
            "subject_cn": "Root CA", "issuer": "CN=Root CA",
            "issuer_cn": "Root CA",
            "not_after": "2030-01-01T00:00:00+00:00"}
    chain = analyze_certificate_chain([leaf, inter, root], True,
                                      enumerated=True)
    assert chain["status"] == "VERIFIED"
    assert chain["expired_intermediates"] == ["Inter CA"]
    assert all(item["issuer_matches_next_subject"]
               for item in chain["issuer_relationships"])

    broken = analyze_certificate_chain(
        [leaf, dict(inter, subject="CN=Other CA")], False,
        "self-signed certificate", enumerated=True)
    assert broken["status"] == "INVALID_CHAIN"

    missing = analyze_certificate_chain(
        [leaf], False,
        "unable to get local issuer certificate", enumerated=False)
    assert missing["status"] == "INCOMPLETE_SUSPECTED"
    assert missing["missing_intermediate_suspected"] is True
    assert missing["expired_intermediate_check"] == "NOT TESTED"
    # Server-supplied is never trusted on its own.
    supplied = analyze_certificate_chain([leaf, inter, root], False,
                                         "self-signed certificate",
                                         enumerated=True)
    assert supplied["trust_verified"] is False
    assert supplied["status"] == "UNTRUSTED"


@needs_cryptography
def test_der_parsing_signature_and_key():
    rsa_cert = _cert(cn="example.com", subject_key=_key("rsa"),
                     sans_dns=("example.com",), sans_ip=())
    info = parse_certificate_der(rsa_cert.public_bytes(
        serialization.Encoding.DER))
    assert info["subject_cn"] == "example.com"
    assert info["signature_algorithm"] == "sha256WithRSAEncryption"
    assert info["signature_hash"] == "SHA256"
    assert info["public_key_algorithm"] == "RSA"
    assert info["public_key_size_bits"] == 2048
    assert info["sans_dns"] == ["example.com"]
    assert info["self_signed_name"] is True
    assert info["is_ca"] is False

    ec_cert = _cert(cn="ec.example.com", sans_dns=("ec.example.com",),
                    sans_ip=())
    info = parse_certificate_der(ec_cert.public_bytes(
        serialization.Encoding.DER))
    assert info["public_key_algorithm"] == "EC"
    assert info["public_key_size_bits"] == 256
    assert "P-256" in info["public_key_curve"]

    assert parse_certificate_der(b"not a certificate") == {}
    assert parse_certificate_der(None) == {}


@needs_cryptography
def test_weak_signature_and_key_summary():
    # cryptography refuses to sign SHA1, so the weak-signature
    # classification is tested on the parsed-field record (the
    # DER OID map itself is covered by test_der_parsing_*).
    der_info = {"subject": "CN=example.com", "subject_cn": "example.com",
                "issuer": "CN=Old CA", "issuer_cn": "Old CA",
                "serial_number": "01", "sans_dns": ["example.com"],
                "sans_ip": [], "signature_algorithm":
                "sha1WithRSAEncryption", "signature_hash": "SHA1",
                "public_key_algorithm": "RSA",
                "public_key_size_bits": 1024, "is_ca": False,
                "ct_sct_present": False, "self_signed_name": False}
    summary = _certificate_summary("example.com", {}, der_info, False, "x")
    assert summary["weak_signature"] is True
    assert summary["weak_public_key"] is True
    # Certificate signature, handshake signature and cipher hash
    # are separate fields.
    assert summary["signature_hash"] == "SHA1"
    assert summary["handshake_signature_algorithm"] == "NOT TESTED"
    # A real 1024-bit RSA certificate parses to the weak size.
    weak_key_cert = _cert(cn="example.com", subject_key=_key("rsa1024"),
                          sans_dns=("example.com",), sans_ip=())
    info = parse_certificate_der(weak_key_cert.public_bytes(
        serialization.Encoding.DER))
    assert info["public_key_size_bits"] == 1024


# --- 18: OpenSSL capability / NOT TESTABLE ------------------------------------

def test_openssl_capability_not_testable(monkeypatch):
    caps = openssl_capabilities()
    assert caps["openssl_version"]
    for label, has_attr in (("SSLv2", "HAS_SSLv2"), ("SSLv3", "HAS_SSLv3")):
        entry = probe_tls_protocol("example.com", 443, label, 2.0)
        if not getattr(ssl, has_attr, False):
            assert entry["status"] == "NOT TESTABLE"
            assert entry["attempted"] is False
            assert "nothing about the server" in entry["evidence"]
    # Simulate a local stack that cannot offer TLS 1.3.
    monkeypatch.setattr(ssl, "HAS_TLSv1_3", False)
    entry = probe_tls_protocol("example.com", 443, "TLS 1.3", 2.0)
    assert entry["status"] == "NOT TESTABLE"
    assert entry["attempted"] is False


# --- 13/14: DNS failure and timeout -------------------------------------------

def test_dns_failure_is_error_result(monkeypatch):
    def fail(host, allow_private=False, timeout=5.0):
        raise DNSResolutionError("NXDOMAIN for {}".format(host))

    monkeypatch.setattr(web, "resolve_and_validate_host", fail)
    result = run_ssl_info(make_ctx(target="nonexistent.invalid"))
    assert result.extra["verdict"] == "ERROR"
    assert result.extra["error"]["category"] == "DNS_FAILURE"


def test_timeout_is_error_and_probes_inconclusive(monkeypatch):
    monkeypatch.setattr(
        web, "resolve_and_validate_host",
        lambda h, allow_private=False, timeout=5.0: (h, ["192.0.2.10"]))

    def slow(*args, **kwargs):
        raise socket.timeout("timed out")

    analysis = analyze_tls_target("example.com", 443, 2.0, connector=slow)
    assert analysis["status"] == "ERROR"
    assert analysis["error"]["category"] == "TIMEOUT"
    assert analysis["verdicts"]["verdict"] == "ERROR"
    for entry in analysis["protocols"]:
        assert entry["status"] in ("INCONCLUSIVE", "NOT TESTABLE")
        assert entry["status"] != "REJECTED"


# --- real local servers ---------------------------------------------------------

@needs_cryptography
def test_legacy_tls_enabled_real_server(tmp_path, monkeypatch):
    if not ssl.HAS_TLSv1:
        pytest.skip("local OpenSSL cannot serve TLS 1.0")
    cert = _cert(subject_key=_key("rsa"))
    try:
        server = TLSServer(tmp_path, [cert], _key("rsa"),
                           min_version=ssl.TLSVersion.TLSv1,
                           max_version=ssl.TLSVersion.TLSv1,
                           ciphers="DEFAULT@SECLEVEL=0")
    except (ssl.SSLError, ValueError) as exc:
        pytest.skip("local OpenSSL cannot serve TLS 1.0: {}".format(exc))
    with server:
        result = _run(monkeypatch, "127.0.0.1", server.port)
    assert _protocol(result, "TLS 1.0")["status"] == "SUPPORTED"
    assert _protocol(result, "TLS 1.2")["status"] == "REJECTED"
    assert _protocol(result, "TLS 1.3")["status"] == "REJECTED"
    assert result.extra["protocol_verdict"] == "LEGACY TLS ENABLED"
    assert result.extra["verdict"] == "LEGACY TLS ENABLED"
    assert "TLS 1.0" in result.extra["legacy_enabled"]
    # Certificate read by inspection; trust never upgraded.
    assert result.extra["trust_status"] == "not_verified"
    assert any("Legacy protocol TLS 1.0" in f["title"]
               for f in result.findings)


@needs_cryptography
def test_tls12_legacy_rejected_strong_cipher(tmp_path, monkeypatch):
    cert = _cert(subject_key=_key("rsa"))
    with TLSServer(tmp_path, [cert], _key("rsa"),
                   min_version=ssl.TLSVersion.TLSv1_2,
                   max_version=ssl.TLSVersion.TLSv1_2,
                   ciphers="ECDHE-RSA-AES128-GCM-SHA256") as server:
        result = _run(monkeypatch, "127.0.0.1", server.port)
    assert _protocol(result, "TLS 1.2")["status"] == "SUPPORTED"
    assert _protocol(result, "TLS 1.0")["status"] == "REJECTED"
    assert _protocol(result, "TLS 1.1")["status"] == "REJECTED"
    assert _protocol(result, "TLS 1.3")["status"] == "REJECTED"
    assert result.extra["weak_cipher_probe"]["status"] == "REJECTED"
    assert result.extra["ciphers"][0]["assessment"] == "STRONG"
    # Self-signed: certificate verdict fails while the protocol
    # configuration itself is secure - judged independently.
    assert result.extra["certificate_verdict"] == \
        "TRUST VERIFICATION FAILED"
    assert result.extra["protocol_verdict"] == \
        "SECURE CONFIGURATION OBSERVED"
    assert result.extra["certificate"]["self_signed"] is True
    assert result.extra["extras"]["compression"]["status"] == \
        "NOT SUPPORTED"
    assert result.extra["extras"]["secure_renegotiation"]["status"] == \
        "NOT TESTED"
    assert result.extra["extras"]["ocsp_stapling"]["status"] == "NOT TESTED"
    assert result.extra["extras"]["certificate_transparency"]["status"] == \
        "NOT OBSERVED"
    # 15: IPv4 facts recorded.
    assert result.extra["dns"]["ipv4"] == ["127.0.0.1"]
    assert result.extra["peer_ip"] == "127.0.0.1"


@needs_cryptography
def test_tls13_alpn_and_report_generation(tmp_path, monkeypatch):
    if not ssl.HAS_TLSv1_3:
        pytest.skip("local OpenSSL cannot serve TLS 1.3")
    cert = _cert(sans_dns=("localhost",))
    with TLSServer(tmp_path, [cert], _key("ec"),
                   min_version=ssl.TLSVersion.TLSv1_3,
                   max_version=ssl.TLSVersion.TLSv1_3,
                   alpn=["h2", "http/1.1"]) as server:
        result = _run(monkeypatch, "127.0.0.1", server.port)
    assert _protocol(result, "TLS 1.3")["status"] == "SUPPORTED"
    assert _protocol(result, "TLS 1.2")["status"] == "REJECTED"
    assert result.extra["tls_version"] == "TLSv1.3"
    assert result.extra["ciphers"][0]["assessment"] == "STRONG"
    assert result.extra["extras"]["alpn"]["status"] == "SUPPORTED"
    assert result.extra["extras"]["alpn"]["selected"] == "h2"
    assert result.extra["extras"]["session_resumption"]["status"] in (
        "SUPPORTED", "NOT OBSERVED", "INCONCLUSIVE")
    # 19: every report format carries the analysis.
    payload = json.loads(render_json(result))
    assert len(payload["extra"]["protocols"]) == 6
    assert payload["extra"]["verdict"] == result.extra["verdict"]
    for rendered in (render_txt(result), render_html(result)):
        assert "TLS 1.3" in rendered
    evidence = json.loads(render_evidence(result))
    assert evidence["tool"] == "ssl-info"
    assert evidence["finding_count"] == len(result.findings)
    sarif = json.loads(render_sarif(result))
    assert sarif["runs"][0]["tool"]["driver"]["name"]
    assert sarif["runs"][0]["properties"]["finding_count"] == \
        len(result.findings)
    assert render_pdf(result).startswith(b"%PDF")
    labels = [row["label"] for row in result.rows]
    for section in ("[Certificate Validation]", "[TLS Protocol Analysis]",
                    "[Cipher Analysis]", "[Certificate Chain]",
                    "[Security Findings]"):
        assert section in labels


@needs_cryptography
def test_weak_cipher_real_server(tmp_path, monkeypatch):
    cert = _cert(subject_key=_key("rsa"))
    try:
        server = TLSServer(tmp_path, [cert], _key("rsa"),
                           min_version=ssl.TLSVersion.TLSv1_2,
                           max_version=ssl.TLSVersion.TLSv1_2,
                           ciphers="AES128-SHA:@SECLEVEL=0")
    except (ssl.SSLError, ValueError) as exc:
        pytest.skip("local OpenSSL cannot serve AES128-SHA: {}".format(exc))
    with server:
        result = _run(monkeypatch, "127.0.0.1", server.port)
    assert result.extra["cipher"][0] == "AES128-SHA"
    assert result.extra["protocol_verdict"] == "WEAK CIPHER DETECTED"
    assert "AES128-SHA" in result.extra["weak_cipher_names"]
    weak = result.extra["ciphers"][0]
    assert "sha1_mac" in weak["weak_flags"]
    assert "rsa_key_exchange_no_forward_secrecy" in weak["weak_flags"]
    assert any("Weak cipher" in f["title"] for f in result.findings)


@needs_cryptography
def test_expired_and_self_signed_real_server(tmp_path, monkeypatch):
    cert = _cert(days_before=30, days_after=-2)
    # days_after negative: rebuild with explicit past expiry.
    now = datetime.now(timezone.utc)
    key = _key("ec")
    cert = (
        x509.CertificateBuilder().subject_name(_name("localhost"))
        .issuer_name(_name("localhost")).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=30))
        .not_valid_after(now - timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName(
            [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
        .sign(key, hashes.SHA256()))
    with TLSServer(tmp_path, [cert], key,
                   min_version=ssl.TLSVersion.TLSv1_2) as server:
        result = _run(monkeypatch, "127.0.0.1", server.port)
    assert result.extra["certificate"]["date_status"] == "expired"
    assert result.extra["certificate_verdict"] == "CERTIFICATE EXPIRED"
    assert result.extra["verdict"] == "CERTIFICATE EXPIRED"
    assert result.extra["certificate"]["self_signed"] is True
    assert any("Expired certificate" in f["title"] for f in result.findings)


@needs_cryptography
def test_hostname_mismatch_and_wildcard(tmp_path, monkeypatch):
    wild = _cert(cn="*.example.test", sans_dns=("*.example.test",),
                 sans_ip=())
    with TLSServer(tmp_path, [wild], _key("ec"),
                   min_version=ssl.TLSVersion.TLSv1_2) as server:
        matched = _run(monkeypatch, "www.example.test", server.port)
        apex = _run(monkeypatch, "example.test", server.port)
    assert matched.extra["hostname_check"]["matched"] is True
    assert matched.extra["hostname_check"]["kind"] == "wildcard"
    assert matched.extra["apex"]["covered"] is False
    # Wildcard never covers the apex: hostname mismatch verdict.
    assert apex.extra["hostname_check"]["matched"] is False
    assert apex.extra["certificate_verdict"] == "HOSTNAME MISMATCH"


@needs_cryptography
def test_missing_intermediate_real_server(tmp_path, monkeypatch):
    root_key, inter_key, leaf_key = _key("ec"), ec.generate_private_key(
        ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    root = _cert(cn="Root CA", subject_key=root_key, is_ca=True,
                 sans_ip=())
    inter = _cert(cn="Inter CA", issuer_cn="Root CA",
                  subject_key=inter_key, issuer_key=root_key,
                  is_ca=True, sans_ip=())
    leaf = _cert(cn="localhost", issuer_cn="Inter CA",
                 subject_key=leaf_key, issuer_key=inter_key)
    assert inter is not None and root is not None
    # Server presents the leaf only: the intermediate is missing.
    with TLSServer(tmp_path, [leaf], leaf_key,
                   min_version=ssl.TLSVersion.TLSv1_2) as server:
        result = _run(monkeypatch, "127.0.0.1", server.port)
    assert result.extra["trust_status"] == "failed"
    assert result.extra["chain"]["missing_intermediate_suspected"] is True
    assert result.extra["chain"]["status"] == "INCOMPLETE_SUSPECTED"
    assert any("Incomplete certificate chain" in f["title"]
               for f in result.findings)


@needs_cryptography
def test_ipv6_real_server(tmp_path, monkeypatch):
    cert = _cert(sans_ip=("::1",))
    try:
        server = TLSServer(tmp_path, [cert], _key("ec"),
                           min_version=ssl.TLSVersion.TLSv1_2, host="::1")
    except OSError as exc:
        pytest.skip("IPv6 loopback unavailable: {}".format(exc))
    with server:
        result = _run(monkeypatch, "[::1]", server.port, resolve_ip="::1")
    assert result.extra["dns"]["ipv6"] == ["::1"]
    assert result.extra["peer_ip"] == "::1"
    assert result.extra["hostname_check"]["matched"] is True
    assert result.extra["extras"]["sni_behavior"]["status"] == "NOT TESTED"


@needs_cryptography
def test_sni_behavior_real_server(tmp_path, monkeypatch):
    default_cert = _cert(cn="default.test", sans_dns=("default.test",),
                         sans_ip=())
    sni_cert = _cert(cn="example.test", sans_dns=("example.test",),
                     sans_ip=())
    sni_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert_file = tmp_path / "sni.pem"
    key_file = tmp_path / "sni-key.pem"
    cert_file.write_bytes(_pem(sni_cert))
    key_file.write_bytes(_key_pem(_key("ec")))
    sni_ctx.load_cert_chain(str(cert_file), str(key_file))
    with TLSServer(tmp_path, [default_cert], _key("ec"),
                   min_version=ssl.TLSVersion.TLSv1_2,
                   sni_context=sni_ctx) as server:
        result = _run(monkeypatch, "example.test", server.port)
    # SNI selected the example.test certificate.
    assert result.extra["certificate"]["subject_cn"] == "example.test"
    assert result.extra["hostname_check"]["matched"] is True
    sni = result.extra["extras"]["sni_behavior"]
    assert sni["status"] == "DIFFERENT CERTIFICATE"
    assert "default.test" in sni["detail"]


@needs_cryptography
def test_tool58_shares_engine_and_host_port(tmp_path, monkeypatch):
    from isf.plugins import info_gathering as ig

    cert = _cert(subject_key=_key("rsa"))
    with TLSServer(tmp_path, [cert], _key("rsa"),
                   min_version=ssl.TLSVersion.TLSv1_2,
                   max_version=ssl.TLSVersion.TLSv1_2,
                   ciphers="ECDHE-RSA-AES128-GCM-SHA256") as server:
        result = ig.run_ssl_discovery(make_ctx(
            target="127.0.0.1:{}".format(server.port),
            options={"allow_private": True}, timeout=5))
    labels = {row["label"]: row["value"] for row in result.rows}
    assert labels["TLS version"] == "TLSv1.2"
    assert labels["Cipher assessment"].startswith("STRONG")
    assert result.extra["cipher_analysis"]["assessment"] == "STRONG"
    assert result.extra["certificate_der_info"]["public_key_size_bits"] \
        == 2048
    assert result.extra["port"] == server.port
