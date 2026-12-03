# ISF v7.8.0 — Professional Engineering Fix & Security Hardening Audit

Date: 2026-12-03. Auditor: automated hardening pass on the v7.8.0
codebase (commit bdcd6132 on GitHub; local source `ISF-v7.8.0/`).
Working copy: `ISF-v7.8.0-hardening/` — the original v7.8.0 files
were not modified. Version was **not** changed: this is a hardening
pass on the same 7.8.0 release, not a new release. Nothing in this
pass was pushed, uploaded or released.

## 1. Actual version (verified, not assumed)

| Source | Version |
|---|---|
| `isf/__init__.py` (`__version__`) | 7.8.0 |
| `pyproject.toml` | 7.8.0 |
| `isf/android/__init__.py` | 7.8.0 |
| CLI `--version` output | `ISF 7.8.0` |
| `USER_AGENT` | `DARK-IBRAHIM-ISF/7.8.0` |
| README / CHANGELOG | 7.8.0 (badge, headings, text) |
| Plugin registry | **32 tools**, 6 categories (verified by counting `get_plugins()`) |
| Test suite | **448 tests** (416 baseline + 32 new hardening tests), all passing |

No version mismatch was found. `setup.py` does not exist (pyproject
only) — nothing to synchronise there. No GitHub Release exists for
v7.8.0 yet; that is a release-management fact, not a code mismatch.

## 2. Files inspected

59 files in the project (55 text files + logo.jpg + 2 screenshots +
`.github/workflows/ci.yml`). Every Python module was read: 26 source
files in `isf/` (core, plugins, android engines) and 17 test files.
Total Python: ~10,400 lines including tests.

## 3. Findings

### 3.1 Fixed

| # | Severity | Issue | Location | Fix | Test |
|---|---|---|---|---|---|
| H1 | HIGH | **Quarantine path traversal.** `verify_quarantine()` and `restore_file()` used the user-supplied stored name directly as a path component (`qdir / stored_name`, `qdir / (stored_name + ".json")`), so `../../secret.txt` escaped the quarantine directory and restore could copy an arbitrary file. `list_quarantine()` also joined a stored name taken from a metadata JSON file. | `isf/android/quarantine.py` | `is_safe_stored_name()` (single plain file name only: no `/`, `\`, `..`, `:`, leading dot) enforced in verify/restore/list; symlinked quarantine dirs, stored files and metadata files refused. | `test_quarantine_verify_rejects_traversal`, `test_quarantine_restore_rejects_traversal`, `test_quarantine_restore_never_writes_outside`, `test_quarantine_list_skips_crafted_traversal_metadata`, `test_quarantine_refuses_symlinked_directory`, `test_quarantine_verify_refuses_symlinked_sample` |
| M1 | MEDIUM | **APK ZIP bomb.** `analyze_apk()` ran `testzip()` and `zf.read("AndroidManifest.xml")` with no decompression cap — a crafted APK could inflate gigabytes from a small file. | `isf/android/apk_analyze.py` | Total decompressed size (1 GB), entry count (100,000) and manifest size (20 MB, capped read) checked from the central directory *before* decompression; oversized manifest reported once, never parsed. | `test_apk_total_uncompressed_cap`, `test_apk_entry_count_cap`, `test_apk_oversized_manifest_reported_once` |
| M2 | MEDIUM | **Forensic-log memory exhaustion.** `analyze_log_file()` read the whole file into memory twice (hash pass + `read_text()`) with no size cap, before the 200,000-line cap was ever checked. | `isf/android/forensic_log.py` | 100 MB size cap enforced via `stat()` first; log now streamed line by line. | `test_forensic_log_size_cap`, `test_forensic_log_line_cap_streamed`, `test_forensic_log_still_works_streamed` |
| M3 | MEDIUM | **Unbounded file reads.** Device reports, connections files, IOC rules and observables files were read with unbounded `read_text()`. | `device_audit.py`, `net_monitor.py`, `c2_ioc.py`, `plugins/android.py` | Shared `isf.android.read_text_capped()` (size checked by `stat()` before reading): device reports 10 MB, connections 50 MB, IOC rules 1 MB, observables 10 MB. | `test_device_report_size_cap`, `test_connections_file_size_cap`, `test_ioc_rules_file_size_cap`, `test_c2_plugin_observables_file_size_cap` |
| L1 | LOW | **C2 IOC regex ReDoS.** Analyst-supplied URL patterns are regexes executed per observable; a nested-quantifier pattern (`(a+)+`) can hang the matcher. | `isf/android/c2_ioc.py` | Patterns over 500 chars or with nested quantifiers dropped with a warning; rule lists capped (1,000 patterns / 10,000 others); observables capped at 4,096 chars and 100,000 per run; hash files capped at 500 MB. | `test_ioc_long_pattern_dropped`, `test_ioc_nested_quantifier_pattern_dropped`, `test_ioc_observable_length_cap`, `test_ioc_observable_count_cap`, `test_ioc_hash_file_size_cap` |
| L2 | LOW | **Unvalidated IP interpolated into a URL.** `ip_api_lookup()` put its argument straight into the `ip-api.com/json/<ip>` path; `/`, `?` or `..` in the value would reach a different endpoint. | `isf/core/utils.py` | Helper now returns `None` unless the value is a valid IPv4 address (defense in depth — callers already validate). | `test_ip_api_lookup_rejects_non_ipv4` (asserts no network call is made) |
| L3 | LOW | **AXML component false positives.** Binary-manifest detection used substring matching (`"Service" in value`), classifying strings like `ServiceHelper` / `MyServiceManager` as services. | `isf/android/apk_analyze.py` | Component names must now look like class names (suffix, or dotted last segment ending in the suffix). | `test_axml_component_classification_no_substring_fp` |

### 3.2 Audited, no fix needed (with reason)

- **SSRF / `safe_fetch()`** (`isf/core/utils.py`): scheme + hostname
  validation, DNS resolution with a real timeout, all non-public
  ranges blocked (loopback, RFC 1918, link-local incl. 169.254.169.254,
  CGNAT, documentation, benchmarking, multicast, reserved, IPv6
  equivalents, IPv4-mapped unwrapping), per-hop redirect
  re-validation (max 5), 1 MB body cap, total deadline `2 * timeout`.
  Covered by 24 existing SSRF tests. No change.
- **Command injection (ping)**: `subprocess.run` with a list (no
  shell), host validated by `validate_host()` (leading `-` and shell
  characters rejected). No change.
- **Temp files / atomic config writes**: `tempfile.mkstemp` (0600)
  + `os.replace`, temp file removed on failure. No change.
- **Report export**: HTML output escapes every value (`html.escape`);
  report filenames sanitise the tool slug; reports never store raw
  WHOIS replies (registrant PII). No change.
- **Logging**: no secrets or credentials are logged; log/history
  writers never raise. No change.
- **TLS**: `requests` defaults apply (verify on) everywhere; no
  `verify=False` anywhere in the codebase. No change.
- **Direct fixed-host API calls** (not through `safe_fetch()`):
  GitHub username search, MAC vendor lookup, release update check.
  These never fetch a user-supplied URL — the host is fixed and the
  interpolated value is strictly validated (username regex, MAC
  regex, fixed URL + strict version parsing). Reviewed and accepted;
  `SECURITY.md` now says this precisely instead of claiming every
  fetch goes through `safe_fetch()`.
- **Android engines**: static analysis only, verified by reading all
  seven modules — no APK execution, no device connection, no network
  calls, no persistence/stealth/credential code anywhere. Quarantine
  copies (never executes) and verifies SHA-256 before and after.
- **Subprocess**: only `ping`, list-form, validated host, 20 s
  timeout. No change.
- **No `eval` / `exec` / `pickle` / `yaml.load` (unsafe) anywhere.**

### 3.3 Documentation corrections (3)

1. `SECURITY.md` — the SSRF claim ("every tool that fetches a URL
   goes through `safe_fetch()`") was overstated; corrected to
   user-supplied URLs, with the three fixed-host calls documented.
2. `docs/android-audit.md` — test-suite line said "16 files, 350
   tests, 25-tool contract"; corrected to "17 files, 448 tests,
   32-tool contract".
3. `CHANGELOG.md` — the 7.8.0 entry said "Coverage was not measured
   (pytest-cov is not installed...)"; coverage is now measured
   (83% at 416 tests, 84% at 448 tests). A new `[Unreleased]`
   hardening section lists all fixes above.

## 4. Test results (actual, re-run)

- **448 passed, 0 failed, 0 skipped** — `pytest tests/ -q`
  (baseline 416 + 32 new tests in `tests/test_hardening.py`).
  Run twice: once with coverage, once plain. CLI smoke: `--version`
  prints `ISF 7.8.0`; `--list` renders all 32 tools.
- **Coverage: 84% total** (3,239 statements, 524 missed),
  measured with pytest-cov 7.1.0 / coverage 7.18.0 — above the
  80% target. Per-module lows are pre-existing interactive/error
  branches: `isf/main.py` 76%, `isf/plugins/osint.py` 73%,
  `isf/plugins/android.py` 78%, `isf/plugins/new_tools.py` 79%.
  `isf/__main__.py` went from 0% to 100% (new entry-point test).
  Remaining misses are mostly interactive-menu and rare error
  branches, not security logic.

## 5. Remaining security risks (honest)

1. **DNS rebinding TOCTOU (small, pre-existing).** `safe_fetch()`
   validates the resolved IP immediately before connecting but does
   not pin the TCP connection to it; a hostile DNS server could
   change its answer in between. The window is tiny and redirect
   re-validation closes the main delivery path. Fixing it fully
   needs connection pinning (custom adapter resolving once) — a
   larger change, left for a future pass.
2. **ReDoS guard is heuristic.** Length + nested-quantifier
   rejection catches the classic catastrophic patterns, but it is
   not a proof. Treat shared IOC feeds as untrusted data.
3. **ZIP central-directory sizes are trusted for the pre-check.**
   A lying header could understate sizes; the capped manifest read
   and the 1 GB total check bound the damage, and `testzip()`
   still verifies integrity. A fully adversarial archive could
   still cost up to ~1 GB of decompression work.
4. **No live-device verification.** Kali / Termux / NetHunter
   Rootless / ARM64 / Python 3.9–3.11 were not tested here
   (Python 3.12 sandbox only). The user must verify on a device.
5. **CI not re-run for this pass.** The workflow file is unchanged
   and the suite passes locally, but no GitHub Actions run exists
   for the hardening copy (nothing was pushed).

## 6. Platform compatibility (verified vs not tested)

| Platform | Result |
|---|---|
| Linux x86_64, Python 3.12.3 (sandbox) | Verified — 448 tests pass, CLI works |
| Kali Linux, Termux, NetHunter Rootless, Arch, Debian, ARM64/aarch64, Python 3.9–3.11 | **Not tested** — user to verify on device |
| PEP 668 install | Docs already correct (venv install; `pip install --break-system-packages` explicitly warned against) |
| Termux DNS fallback | Already implemented (public resolvers 8.8.8.8 / 1.1.1.1 when the system resolver is unusable); no change needed |
| Root privileges | Not required by any tool or fix |

## 7. Modified files (15)

- `isf/android/__init__.py` — shared caps + `read_text_capped()` + `is_safe_stored_name()`
- `isf/android/quarantine.py` — traversal validation, symlink refusal
- `isf/android/apk_analyze.py` — ZIP-bomb caps, capped manifest read, AXML component fix
- `isf/android/forensic_log.py` — size cap + streaming
- `isf/android/device_audit.py` — capped report read
- `isf/android/net_monitor.py` — capped connections read
- `isf/android/c2_ioc.py` — ReDoS guard, rule/observable/hash caps
- `isf/plugins/android.py` — capped observables read
- `isf/core/utils.py` — `ip_api_lookup()` IPv4 validation
- `tests/test_hardening.py` — 32 new regression tests
- `README.md` — test count 416 → 448; hardening section added
- `CHANGELOG.md` — `[Unreleased]` hardening section; coverage line corrected
- `SECURITY.md` — SSRF claim corrected; hardening notes added
- `docs/android-audit.md` — test-suite line corrected
- `docs/security-audit.md` — this report (new file)

No files were deleted. No existing tool, command or feature was
removed. No test was modified to hide a failure (one test
expectation was corrected because the code's designed behaviour —
net-monitor records unparseable input as an error row — was
asserted incorrectly in the new test itself).
