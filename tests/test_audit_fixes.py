"""Regression tests for the 2026-12-10 six-area audit fixes.

Covers: blind-SQLi boolean probes appending to the original value,
report redaction in every export format, lazy phonenumbers import,
registry discovery warning spam, and the README NetHunter/Termux
install split. All offline; mocked transports only.
"""

import logging
import subprocess
import sys
import zlib
from pathlib import Path

from isf.core.report import (ToolResult, render_evidence, render_html,
                             render_json, render_pdf, render_sarif,
                             render_txt)
from isf.plugins.sqli_engine import assess_url
from tests.conftest import FakeResponse

SECRET = "FAKESECRET12345"
ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Fix 2: blind SQLi boolean differential appends to the original value
# ---------------------------------------------------------------------------

def test_blind_sqli_boolean_probe_appends_to_original_value():
    """WHERE name='<value>' semantics: the baseline row only comes
    back when the original value is preserved and the true
    condition holds. Replacing the value (the old behaviour) loses
    the row for both conditions and misses the injection."""
    seen = []

    def blind_get(session, url, timeout=None, allow_private=False):
        seen.append(url)
        if "q=apple" in url and "AND+%271%27%3D%272" not in url:
            return FakeResponse(status_code=200,
                                text="apple product page", url=url)
        return FakeResponse(status_code=200,
                            text="no results found", url=url)

    result = assess_url("https://example.com/search?q=apple",
                        mode="sqli", get_fn=blind_get)
    assert result["verdict"] == "potential_candidate"
    kinds = {(f["parameter"], f["method"]) for f in result["findings"]}
    assert ("q", "boolean_differential") in kinds
    # Both boolean probes kept the original value as a prefix.
    assert any("q=apple%27+AND+%271%27%3D%271" in u for u in seen)
    assert any("q=apple%27+AND+%271%27%3D%272" in u for u in seen)


def test_parameterised_endpoint_boolean_pair_is_clean_not_inconclusive():
    """Parameterised query: both appended values match no row, so
    the pair behaves the same — a clean result, not inconclusive."""
    def param_get(session, url, timeout=None, allow_private=False):
        if url.endswith("q=apple"):
            return FakeResponse(status_code=200,
                                text="apple product page", url=url)
        return FakeResponse(status_code=200,
                            text="no results found", url=url)

    result = assess_url("https://example.com/search?q=apple",
                        mode="sqli", get_fn=param_get)
    assert result["findings"] == []
    assert result["verdict"] == "no_candidates"
    assert result["inconclusive_reasons"] == []


# ---------------------------------------------------------------------------
# Fix 3: redaction in every report format
# ---------------------------------------------------------------------------

def _leaky_result():
    return ToolResult(
        tool="vuln-scan",
        title="Scan api_key={}".format(SECRET),
        target="https://lab.local/x?api_key={}".format(SECRET),
        rows=[{"label": "Endpoint",
               "value": "https://lab.local/?token={}".format(SECRET)}],
        summary="done api_key={}".format(SECRET),
        extra={"api_key": SECRET,
               "nested": {"endpoint":
                          "https://lab.local/?api_key={}".format(SECRET)}},
        findings=[{
            "title": "Issue api_key={}".format(SECRET),
            "severity": "high",
            "confidence": 80,
            "evidence": "Authorization: Bearer {}".format(SECRET),
            "remediation": "Rotate api_key={}".format(SECRET),
            "endpoint": "https://lab.local/?api_key={}".format(SECRET),
            "status": "potential_candidate",
        }],
    )


def test_redaction_no_secret_in_any_text_format():
    result = _leaky_result()
    for name, rendered in (
            ("json", render_json(result)),
            ("html", render_html(result)),
            ("txt", render_txt(result)),
            ("sarif", render_sarif(result)),
            ("evidence", render_evidence(result))):
        assert SECRET not in rendered, name
        assert "[REDACTED]" in rendered, name


def test_redaction_no_secret_in_pdf():
    pdf = render_pdf(_leaky_result())
    assert pdf.startswith(b"%PDF-")
    assert SECRET.encode() not in pdf
    # Also check inside the compressed content streams.
    for chunk in pdf.split(b"stream\n")[1:]:
        stream = chunk.split(b"\nendstream")[0]
        try:
            text = zlib.decompress(stream)
        except zlib.error:
            continue
        assert SECRET.encode() not in text


# ---------------------------------------------------------------------------
# Fix 4: phonenumbers lazy import
# ---------------------------------------------------------------------------

def test_phonenumbers_not_imported_at_startup():
    code = (
        "import sys\n"
        "from isf.plugins import get_plugins\n"
        "assert len(get_plugins()) == 60\n"
        "assert 'phonenumbers' not in sys.modules, 'eager import'\n"
        "print('lazy-ok')\n"
    )
    proc = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT),
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert "lazy-ok" in proc.stdout


def test_phonenumbers_loader_returns_tuple():
    from isf.plugins.osint import _load_phonenumbers

    loaded = _load_phonenumbers()
    assert isinstance(loaded, tuple) and len(loaded) == 4
    # Either fully available or fully absent — never half-loaded.
    assert all(part is None for part in loaded) or \
        all(part is not None for part in loaded)


# ---------------------------------------------------------------------------
# Fix 6: registry discovery does not spam duplicate warnings
# ---------------------------------------------------------------------------

def test_discover_repeated_calls_no_duplicate_warnings():
    from isf.plugins import discover, get_plugin, get_plugins

    messages = []

    class _Handler(logging.Handler):
        def emit(self, record):
            messages.append(record.getMessage())

    logger = logging.getLogger("isf")
    handler = _Handler(level=logging.WARNING)
    logger.addHandler(handler)
    try:
        discover()
        discover()
        assert len(get_plugins()) == 60
        assert get_plugin("phone-info") is not None
    finally:
        logger.removeHandler(handler)
    assert not any("Duplicate plugin slug" in m for m in messages)


# ---------------------------------------------------------------------------
# Fix 5: README install sections (apt for NetHunter, pkg for Termux)
# ---------------------------------------------------------------------------

def test_readme_nethunter_uses_apt_pkg_only_under_termux():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    nethunter = readme.index("### Kali NetHunter rootless")
    termux = readme.index("### Termux (Android, ARM64)")
    assert nethunter < termux
    assert "apt install" in readme[nethunter:termux]
    assert "pkg install" not in readme[nethunter:termux]
    assert "pkg install python git" in readme[termux:]
    assert readme.count("pkg install") == 1
