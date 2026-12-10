"""Curated CWE + CVSS mapping for ISF finding types (Phase 4).

Every unified finding is enriched from this catalog: a stable
``finding_type`` key, CWE id/name/reference URL, and a CVSS v3.1
block computed from a curated default vector with a written
rationale. Rules that keep the mapping honest:

* A finding type with no catalog entry stays unmapped — ``cwe`` and
  ``cvss`` are ``None``, never guessed.
* An explicit CWE set by the producing tool wins over the catalog;
  the catalog only fills a missing CWE.
* Severity consistency: catalog vectors are chosen per severity
  variant so the CVSS severity band matches the finding severity.
  When a producer reports a severity with no curated variant (for
  example an informational header result, or a critical device
  integrity failure with no meaningful base-metric scenario),
  ``cvss`` is ``None`` with a ``cvss_note`` explaining why, instead
  of a score that contradicts the stated severity.
* CVE candidates carry the NVD-published score when the producer
  supplies one (vector unknown, so ``vector`` is ``None``); no
  vector is invented for them.
"""

from __future__ import annotations

import re
from typing import Any, Optional

from isf.core.cvss import cvss_dict, severity_band

CWE_URL_TEMPLATE = "https://cwe.mitre.org/data/definitions/{}.html"

CWE_NAMES = {
    "CWE-20": "Improper Input Validation",
    "CWE-79": "Improper Neutralization of Input During Web Page "
              "Generation ('Cross-site Scripting')",
    "CWE-89": "Improper Neutralization of Special Elements used in "
              "an SQL Command ('SQL Injection')",
    "CWE-200": "Exposure of Sensitive Information to an "
               "Unauthorized Actor",
    "CWE-209": "Generation of Error Message Containing Sensitive "
               "Information",
    "CWE-250": "Execution with Unnecessary Privileges",
    "CWE-311": "Missing Encryption of Sensitive Data",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-347": "Improper Verification of Cryptographic Signature",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-359": "Exposure of Personal Information to an "
               "Unauthorized Actor",
    "CWE-489": "Active Debug Code",
    "CWE-494": "Download of Code Without Integrity Check",
    "CWE-525": "Use of Web Browser Cache Containing Sensitive "
               "Information",
    "CWE-552": "Files or Directories Accessible to External Parties",
    "CWE-601": "URL Redirection to Untrusted Site ('Open Redirect')",
    "CWE-639": "Authorization Bypass Through User-Controlled Key",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-862": "Missing Authorization",
    "CWE-942": "Permissive Cross-domain Policy with Untrusted Domains",
    "CWE-1021": "Improper Restriction of Rendered UI Layers or Frames",
    "CWE-1104": "Use of Unmaintained Third Party Components",
    "CWE-1275": "Sensitive Cookie with Improper SameSite Attribute",
    "CWE-1336": "Improper Neutralization of Special Elements Used "
                "in a Template Engine",
    "CWE-1390": "Weak Authentication",
}


def _v(av, ac, pr, ui, s, c, i, a):
    return ("CVSS:3.1/AV:{}/AC:{}/PR:{}/UI:{}/S:{}/C:{}/I:{}/A:{}"
            .format(av, ac, pr, ui, s, c, i, a))


# Recurring vector shapes (band verified in tests):
_NET_READ_HIGH = _v("N", "L", "N", "N", "U", "H", "N", "N")        # 7.5
_NET_READ_MED = _v("N", "L", "N", "N", "U", "L", "N", "N")         # 5.3
_NET_READ_LOW = _v("N", "H", "N", "R", "U", "L", "N", "N")         # 3.1
_XSS_MED = _v("N", "L", "N", "R", "C", "L", "L", "N")              # 6.1
_CSRF_MED = _v("N", "L", "N", "R", "U", "N", "L", "N")             # 4.3
_CSRF_LOW = _v("N", "H", "N", "R", "U", "N", "L", "N")             # 3.1
_LOCAL_PRIV_MED = _v("L", "L", "N", "N", "U", "L", "L", "N")       # 5.1
_PHYSICAL_FULL_HIGH = _v("P", "L", "N", "N", "C", "H", "H", "H")   # 7.9

# Each entry: key, title regex, CWE, vector(s), rationale.
# ``vectors`` is one vector string, a {severity: vector} dict, or
# None when no base-metric score is meaningful for the type.
_CATALOG = [
    # --- Web / API (Phase 2 + classic web checks) ---
    ("sql-injection-candidate", r"possible sql injection", "CWE-89",
     _v("N", "L", "N", "N", "U", "L", "L", "N"),
     "Candidate only: partial read/write impact assumed until "
     "exploitation is confirmed manually."),
    ("reflected-xss-candidate", r"reflected xss|possible reflected xss",
     "CWE-79", _XSS_MED,
     "Victim interaction required; impact scoped to the victim "
     "browser session."),
    ("dom-xss-signal", r"dom xss signal", "CWE-79", _XSS_MED,
     "Static source+sink signal; scored as a potential DOM XSS "
     "pending data-flow confirmation."),
    ("ssti-candidate", r"template injection candidate", "CWE-1336",
     _v("N", "L", "N", "N", "U", "H", "L", "L"),
     "Arithmetic evaluation confirmed; full code execution not "
     "proven, so integrity/availability impact is capped."),
    ("template-error-signal", r"template error signal", "CWE-1336",
     _v("N", "H", "N", "N", "U", "L", "N", "N"),
     "Error signal only; exploitation conditions unconfirmed."),
    ("idor-cross-account", r"cross-account object access", "CWE-639",
     _v("N", "L", "L", "N", "C", "H", "N", "N"),
     "Authenticated attacker reads another account's object; "
     "scope changes to the victim's data."),
    ("idor-unauthenticated", r"object accessible without authentication",
     "CWE-862", _NET_READ_HIGH,
     "Object data readable with no authentication at all."),
    ("api-sensitive-unauthenticated",
     r"(api response exposes|unauthenticated api endpoint exposes) "
     r"sensitive fields", "CWE-200", _NET_READ_HIGH,
     "Sensitive fields returned without authentication "
     "(field names observed; values not recorded)."),
    ("api-docs-exposed", r"api documentation / schema exposed",
     "CWE-200", _NET_READ_MED,
     "Schema disclosure aids further attacks; no data exposure "
     "by itself."),
    ("api-sensitive-path-unauthenticated",
     r"sensitive api path responds without authentication",
     "CWE-862", _NET_READ_MED,
     "Sensitive path answers unauthenticated; sampled response "
     "showed no sensitive field names."),
    ("graphql-endpoint", r"graphql endpoint reachable", None, None,
     "Informational reachability note; no weakness scored."),
    ("cors-misconfiguration", r"(api )?cors (policy|misconfiguration)",
     "CWE-942",
     {"high": _v("N", "L", "N", "R", "C", "H", "N", "N"),
      "medium": _v("N", "L", "N", "R", "U", "L", "N", "N")},
     "High: credentialed cross-origin read of victim data. "
     "Medium: risky policy browsers partly block."),
    ("api-missing-xcto",
     r"api json responses missing x-content-type-options",
     "CWE-693", _NET_READ_LOW,
     "MIME-sniffing protection absent on JSON responses."),
    ("api-cacheable-sensitive", r"sensitive api response may be cached",
     "CWE-525", _v("L", "L", "L", "N", "U", "L", "N", "N"),
     "Cached sensitive response readable by a later local user "
     "of the same browser/profile."),
    ("api-verbose-error", r"verbose error / debug detail",
     "CWE-209", _NET_READ_MED,
     "Debug detail in responses aids attacker reconnaissance."),
    ("csrf-token-missing", r"post form without a csrf token",
     "CWE-352", {"medium": _CSRF_MED, "low": _CSRF_LOW},
     "State-changing form without a token; severity follows "
     "whether the form changes state."),
    ("csrf-get-state-change",
     r"state-changing action exposed as a get form", "CWE-352",
     _v("N", "L", "N", "R", "C", "N", "L", "N"),
     "GET action triggerable cross-site by link or image."),
    ("cookie-samesite-missing",
     r"session cookie without samesite", "CWE-1275", _CSRF_LOW,
     "Browser default applies; explicit policy absent."),
    ("cookie-samesite-none-insecure",
     r"session cookie samesite=none without secure", "CWE-1275",
     _CSRF_MED,
     "Cross-site cookie sending explicitly enabled without "
     "the Secure attribute."),
    ("open-redirect", r"open redirect", "CWE-601", _XSS_MED,
     "Trusted-domain redirect usable for phishing; victim "
     "interaction required."),
    ("admin-panel-candidate", r"admin panel candidate", "CWE-862",
     {"medium": _NET_READ_MED,
      "low": _v("N", "H", "N", "N", "U", "L", "N", "N")},
     "Reachable admin surface; authentication strength not "
     "tested (no login attempted)."),
    ("cve-candidate", r"^cve candidate ", None, None,
     "Keyword-matched CVE candidate; the NVD-published score is "
     "carried when available, applicability unconfirmed."),
    # --- Security headers (configuration findings) ---
    ("header-hsts-preload", r"^hsts preload header", "CWE-319", None,
     "Optional preload readiness note; no CVSS base score."),
    ("header-hsts", r"^hsts header (missing|weak|invalid)", "CWE-319",
     _v("N", "H", "N", "R", "U", "H", "N", "N"),
     "Downgrade/MITM window on first or plain-HTTP visits; "
     "network position required."),
    ("header-csp", r"^csp header (missing|weak|invalid)", "CWE-79",
     _XSS_MED,
     "No CSP backstop if an injection point exists; not proof "
     "of an XSS vulnerability by itself."),
    ("header-x-frame-options",
     r"^x-frame-options header (missing|weak|invalid)", "CWE-1021",
     _v("N", "H", "N", "R", "C", "N", "L", "N"),
     "Clickjacking framing possible with victim interaction."),
    ("header-x-content-type-options",
     r"^x-content-type-options header (missing|weak|invalid)",
     "CWE-693", _NET_READ_LOW,
     "MIME-sniffing protection absent."),
    ("header-referrer-policy",
     r"^referrer-policy header (missing|weak|invalid)", "CWE-200",
     _NET_READ_LOW,
     "Full URLs may leak to third parties via Referer."),
    ("header-permissions-policy",
     r"^permissions-policy header (missing|weak|invalid)",
     "CWE-693", _NET_READ_LOW,
     "Browser feature access not restricted by policy."),
    # --- Android manifest / APK (Phase 3) ---
    ("exported-provider-unprotected",
     r"exported content provider without permission", "CWE-862",
     _v("L", "L", "N", "N", "U", "H", "H", "N"),
     "Any installed app can read/write the provider."),
    ("provider-grant-uri", r"content provider grants uri permissions",
     "CWE-862", _v("L", "L", "N", "R", "U", "L", "N", "N"),
     "URI grants may outlive their intended scope."),
    ("exported-component-unprotected",
     r"exported \w+ without permission protection", "CWE-862",
     _LOCAL_PRIV_MED,
     "Component reachable from other apps with no permission "
     "guard; impact depends on its input handling."),
    ("deep-link-cleartext-http",
     r"browsable deep link over cleartext http", "CWE-319",
     _v("N", "H", "N", "R", "U", "H", "N", "N"),
     "HTTP deep link interceptable/hijackable on the network "
     "path."),
    ("deep-link-custom-scheme", r"browsable custom-scheme deep link",
     "CWE-20", _NET_READ_LOW,
     "Any app or page can invoke the link; parameters must be "
     "treated as untrusted."),
    ("legacy-external-storage", r"legacy external storage requested",
     "CWE-552", _v("L", "L", "L", "N", "U", "L", "N", "N"),
     "Opt-out of scoped storage widens file exposure."),
    ("test-only-flag", r"test-only application flag", "CWE-489",
     _v("L", "H", "N", "N", "U", "L", "N", "N"),
     "Test build marker present in a shipped package."),
    ("cleartext-old-target-sdk",
     r"cleartext traffic allowed by old target sdk", "CWE-319",
     _v("N", "H", "N", "N", "U", "L", "N", "N"),
     "Cleartext permitted by pre-28 target default."),
    ("permission-combo-accessibility-overlay",
     r"accessibility service with overlay", "CWE-250",
     _v("L", "L", "N", "R", "C", "H", "H", "N"),
     "Pair can observe and draw over other apps after the user "
     "grants both capabilities."),
    ("permission-combo-sms-internet",
     r"sms access with internet", "CWE-359",
     _v("L", "L", "N", "N", "C", "H", "N", "N"),
     "SMS content could leave the device over the network."),
    ("permission-combo-device-admin", r"^device-admin capability$",
     "CWE-250", _v("L", "L", "N", "R", "U", "N", "L", "L"),
     "Admin policies can lock/wipe after user enrolment."),
    ("permission-combo-install-internet",
     r"package installation with internet", "CWE-494",
     _v("N", "L", "N", "R", "U", "H", "H", "N"),
     "Downloaded packages could be installed after a prompt."),
    ("permission-combo-location-internet",
     r"background location with internet", "CWE-359",
     _v("L", "L", "N", "N", "C", "L", "N", "N"),
     "Background location could be uploaded continuously."),
    ("permission-combo-contacts-internet",
     r"contacts or call-log access with internet", "CWE-359",
     _v("L", "L", "N", "N", "C", "L", "N", "N"),
     "Contacts/call data could be uploaded."),
    ("permission-combo-media-internet",
     r"microphone or camera with internet", "CWE-359",
     _v("L", "L", "N", "N", "C", "L", "N", "N"),
     "Recordings could leave the device."),
    ("permission-combo-all-packages",
     r"all-packages visibility with internet", "CWE-200",
     _v("L", "H", "N", "N", "U", "L", "N", "N"),
     "Installed-app inventory could be uploaded."),
    ("device-admin-receiver", r"device-admin receiver declared",
     "CWE-250", _v("L", "L", "N", "R", "U", "N", "L", "L"),
     "Admin receiver declared; policies need review."),
    ("accessibility-service", r"accessibility service declared",
     "CWE-250", _v("L", "L", "N", "R", "C", "L", "L", "N"),
     "Accessibility can observe and act in other apps after "
     "user enrolment."),
    # --- Own-device ADB audit (Phase 3) ---
    ("verified-boot", r"^verified boot$", "CWE-347",
     {"high": _PHYSICAL_FULL_HIGH},
     "Physical attacker with an unlocked/custom-key boot chain "
     "controls the device. A red (verification-failed) state "
     "is reported critical with no base score: no single "
     "exploit scenario describes it."),
    ("bootloader-lock", r"^bootloader lock$", "CWE-347",
     {"high": _PHYSICAL_FULL_HIGH},
     "Unlocked bootloader allows persistent firmware tampering "
     "with physical access."),
    ("security-patch-age", r"^security patch level$", "CWE-1104",
     None,
     "Patch age alone names no specific vulnerability, so no "
     "CVSS base score is assigned."),
    ("adb-over-tcp", r"^adb over tcp$", "CWE-489",
     _v("A", "L", "N", "N", "U", "H", "H", "H"),
     "Network-adjacent attacker may reach the ADB service."),
    ("wireless-debugging", r"^wireless debugging$", "CWE-489",
     _v("A", "H", "N", "N", "U", "H", "H", "N"),
     "Pairing requirements raise attack complexity."),
    ("usb-debugging", r"^usb debugging$", "CWE-489",
     _v("P", "L", "N", "N", "U", "L", "L", "N"),
     "Physical access to an unlocked, authorized host session."),
    ("developer-options", r"^developer options$", "CWE-489",
     _v("P", "H", "N", "N", "U", "L", "N", "N"),
     "Developer surface enabled on a daily-use device."),
    ("debuggable-build", r"^debuggable build$", "CWE-489",
     _v("L", "L", "N", "N", "U", "H", "N", "N"),
     "userdebug/eng build exposes debugging interfaces."),
    ("build-test-keys", r"^build signing keys$", "CWE-347",
     _v("P", "L", "N", "N", "U", "H", "H", "N"),
     "Firmware signed with public test keys can be replaced "
     "with physical access."),
    ("screen-lock", r"^screen lock$", "CWE-1390",
     _PHYSICAL_FULL_HIGH,
     "No lock screen: physical access is full device access."),
    ("storage-encryption", r"^storage encryption$", "CWE-311",
     _PHYSICAL_FULL_HIGH,
     "Unencrypted storage readable from a lost/stolen device."),
    ("unknown-source-installs", r"^unknown-source installs$",
     "CWE-494", _v("L", "L", "N", "R", "U", "L", "L", "N"),
     "Sideloading allowed after user interaction."),
    ("adb-unauthorized", r"device is not authorized for adb",
     None, None,
     "Audit state note, not a device weakness."),
]

_COMPILED = [
    (key, re.compile(pattern, re.IGNORECASE), cwe, vectors, rationale)
    for key, pattern, cwe, vectors, rationale in _CATALOG
]

CATALOG_KEYS = tuple(key for key, *_ in _CATALOG)


def catalog_entry(key: str) -> Optional[dict[str, Any]]:
    """Return one catalog entry by key (for docs/tests/SARIF)."""
    for entry_key, pattern, cwe, vectors, rationale in _CATALOG:
        if entry_key == key:
            return {"key": entry_key, "pattern": pattern, "cwe": cwe,
                    "vectors": vectors, "rationale": rationale}
    return None


def _match(finding: dict[str, Any]):
    explicit = str(finding.get("finding_type") or "").strip()
    if explicit:
        for entry in _COMPILED:
            if entry[0] == explicit:
                return entry
    title = str(finding.get("title") or "")
    for entry in _COMPILED:
        if entry[1].search(title):
            return entry
    return None


def enrich_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Add finding_type / CWE detail / CVSS block in place.

    Idempotent: enriching an already-enriched finding recomputes the
    same values. Producer-supplied CWE and NVD score are preserved.
    """
    entry = _match(finding)
    severity = str(finding.get("severity") or "info").lower()
    if entry is None:
        finding["finding_type"] = "unmapped"
        cwe = finding.get("cwe") or None
        finding["cwe"] = cwe
        finding["cwe_name"] = CWE_NAMES.get(cwe) if cwe else None
        finding["cwe_url"] = (
            CWE_URL_TEMPLATE.format(cwe.split("-")[1])
            if cwe and cwe.startswith("CWE-") else None)
        finding["cvss"] = None
        finding["cvss_note"] = (
            "No curated CVSS mapping for this finding type; "
            "no score assigned.")
        return finding

    key, _pattern, catalog_cwe, vectors, rationale = entry
    finding["finding_type"] = key
    cwe = finding.get("cwe") or catalog_cwe
    finding["cwe"] = cwe
    finding["cwe_name"] = CWE_NAMES.get(cwe) if cwe else None
    finding["cwe_url"] = (
        CWE_URL_TEMPLATE.format(cwe.split("-")[1])
        if cwe and cwe.startswith("CWE-") else None)

    # CVE candidates: carry the NVD-published score, never a vector.
    nvd_score = finding.get("cvss_score")
    if key == "cve-candidate" and isinstance(nvd_score, (int, float)):
        score = round(float(nvd_score), 1)
        finding["cvss"] = {
            "version": "3.1", "vector": None, "base_score": score,
            "severity_band": severity_band(score), "source": "NVD",
        }
        finding["cvss_rationale"] = rationale
        finding.pop("cvss_note", None)
        return finding

    vector = None
    if isinstance(vectors, dict):
        vector = vectors.get(severity)
    elif isinstance(vectors, str):
        vector = vectors
    if vector is None:
        finding["cvss"] = None
        finding["cvss_note"] = rationale
        finding.pop("cvss_rationale", None)
        return finding
    block = cvss_dict(vector)
    if block["severity_band"] != severity:
        # Consistency guard: never publish a score whose band
        # contradicts the finding severity.
        finding["cvss"] = None
        finding["cvss_note"] = (
            "Curated vector band ({}) does not match the reported "
            "severity ({}); no score assigned. {}".format(
                block["severity_band"], severity, rationale))
        finding.pop("cvss_rationale", None)
        return finding
    finding["cvss"] = block
    finding["cvss_rationale"] = rationale
    finding.pop("cvss_note", None)
    return finding
