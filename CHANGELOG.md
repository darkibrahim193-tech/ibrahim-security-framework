# Changelog

All notable changes to the IBRAHIM SECURITY FRAMEWORK (ISF) are documented here.

## [Unreleased] - 2026-12-03 - PROFESSIONAL ENGINEERING FIX & SECURITY HARDENING

Full repository audit, bug fixing, documentation synchronisation and security hardening of v7.8.0. No version change — this is a hardening pass on the same 7.8.0 release, not a new release. Not uploaded to GitHub yet. Full report: `docs/security-audit.md`.

### Security fixed
- **Quarantine path traversal (HIGH)** — `verify_quarantine` / `restore_file` used a user-supplied stored name directly as a path component, so `../../secret.txt` could escape the quarantine directory. Stored names are now validated (`is_safe_stored_name`: single plain file name only) and symlinked quarantine directories / stored files / metadata files are refused.
- **APK ZIP bomb (MEDIUM)** — `analyze_apk` decompressed entries (`testzip()`, `zf.read()`) with no cap. Total decompressed size (1 GB), entry count (100,000) and manifest size (20 MB, capped read) are now checked before decompression; an oversized manifest is reported once, never parsed.
- **Forensic log memory exhaustion (MEDIUM)** — `analyze_log_file` read the whole file into memory twice with no size cap. A 100 MB size cap is enforced first and the log is now streamed line by line.
- **Unbounded file reads (MEDIUM)** — device reports (10 MB), connections files (50 MB), IOC rules (1 MB) and observables files (10 MB) are now size-capped before reading (`isf.android.read_text_capped`).
- **C2 IOC regex ReDoS (LOW)** — analyst-supplied URL patterns are regexes run per observable. Patterns over 500 chars or with nested quantifiers (`(a+)+`, `(?:\w*)*`) are now dropped with a warning; rule lists are capped (1,000 patterns, 10,000 other entries); observables are capped at 4,096 chars / 100,000 per run; hash files are capped at 500 MB.
- **IP-in-URL validation (LOW)** — `ip_api_lookup()` interpolated its argument into the request path without validating it. It now rejects anything that is not a valid IPv4 address before any network call.
- **AXML false positives (LOW)** — binary-manifest component detection used substring matching (`"Service" in value`), misclassifying strings like `ServiceHelper`. Components now need a class-name shape (suffix or dotted last segment).

### Changed
- `SECURITY.md` corrected: the SSRF claim now says exactly what is true — *user-supplied* URLs go through `safe_fetch()`; the three fixed-host API calls (GitHub username search, MAC vendor lookup, release update check) use strictly validated input, timeouts and TLS verification, and were reviewed in the audit.
- `docs/android-audit.md` corrected: test-suite line now says 17 files / 448 tests / 32-tool contract (was 16 files / 350 tests / 25-tool contract).
- Test count: 416 → **448 tests** (32 new hardening regression tests in `tests/test_hardening.py`), all passing. Real code coverage measured for the first time: **84% total** (baseline 83%), above the 80% target.

### Known limitations (unchanged)
- DNS rebinding TOCTOU window remains (documented in SECURITY.md): `safe_fetch()` validates the resolved IP immediately before connecting but does not pin the TCP connection to it.
- The ReDoS guard is a heuristic (length + nested-quantifier rejection), not a proof — a pathological regex could still be slow; treat shared IOC feeds as untrusted data.
- Kali / Termux / NetHunter Rootless / ARM64 were NOT verified in the build environment (Python 3.12 only) — verify on your own device.

## [7.8.0] - 2026-12-03 - ANDROID SECURITY & MALWARE INTELLIGENCE

A new defensive subsystem: **ISF ANDROID SECURITY & MALWARE INTELLIGENCE**. Seven new tools (32 total, 6 categories). All analysis is static and offline — APKs are inspected without executing them, logs and device reports are read-only, and quarantined samples are copied, never run. No new dependencies (Python standard library only). ISF stays completely free (MIT) through v8.0.8.

### Added
- **Android RAT Detection** (`rat-detect`): scores an APK's RAT/spyware indicator profile from permissions, dangerous combinations, components and package-name fragments (risk 0-100, grade A+-F). Indicators only — never proof of malware.
- **APK Security Analysis** (`apk-analyze`): ZIP integrity, SHA-256, file inventory, plain-XML or binary-AXML (string-pool) manifest inspection, permission risk classification, certificate metadata (presence only — verification needs a keystore), debuggable / allowBackup / old target-SDK flags.
- **Android Network Threat Monitor** (`net-monitor`): analyses supplied connection records and domains — IOC matches, suspicious ports, direct-IP connections, DGA-like high-entropy domains, suspicious TLDs.
- **C2 Indicator Intelligence** (`c2-ioc`): matches observables (domains, IPs, SHA-256 hashes, URLs, ports) against configurable JSON IOC rules (`--ioc-file`). Bundled default rules are generic patterns + labelled examples, not a live feed.
- **Android Device Security Audit** (`device-audit`): audits a supplied device JSON report — root indicators, ADB/developer options, screen lock, encryption, unknown sources, Android version, risky apps. Unknown fields are reported UNKNOWN, never guessed.
- **Android Forensic Log Analysis** (`forensic-log`): parses logcat/syslog logs, flags suspicious events (root, Frida, accessibility/device-admin, exfiltration keywords), builds a timeline and preserves evidence metadata (SHA-256, line count, time range).
- **Malware Sample Quarantine** (`quarantine`): safely isolates a sample — copy by default (move is explicit), SHA-256 verified, metadata record + append-only audit log, with list / verify / restore controls. Quarantined files are never executed.
- **New CLI flags**: `--file` (APK/log/JSON/sample/observables), `--ioc-file`, `--quarantine-dir` (reuses existing `--mode` for the quarantine action).
- **Docs**: `docs/android-audit.md` (repository audit), `docs/android-security.md` (module docs, usage, limitations).

### Changed
- Version bumped to 7.8.0 everywhere. Menu now has 32 tools (exit is 33); the new category "Android Security & Malware Intelligence" appears last.
- Registry contract tests updated from 25 to 32 tools; version tests updated to 7.8.0.

### Tests
- Test suite expanded from 350 to **416 tests** (66 new Android tests covering all seven engines, plugin wrappers and CLI smoke tests). All 416 pass. Coverage measured later in the 2026-12-03 hardening pass: 83% total at 416 tests, 84% at 448 tests.

### Known limitations
- Static, offline analysis only — no live-device access, no app install/run/remove.
- RAT / IOC matches are indicators, not proof of malware.
- Binary AXML manifests are analysed from the string pool only; full binary-XML attribute parsing is out of scope.
- APK certificate presence is not signature verification.
- Bundled IOC rules are examples/patterns, not a live threat feed.
- Kali / Termux / NetHunter Rootless / ARM64 were NOT verified in the build environment (Python 3.12 only) — verify on your own device.

## [5.0.2] - 2026-12-02 - STABILITY, SECURITY & TESTING

A stability, security, compatibility and testing upgrade of v5.0.0. No new tools, no removed tools, no changed commands. ISF stays completely free (MIT) — no paid tiers, no license activation, no feature restrictions.

### Security
- **SSRF protection** (`isf/core/utils.py: safe_fetch()`): every URL-fetching tool now validates the target before requesting — scheme/hostname checks, DNS resolution with a real timeout, loopback/private/link-local/reserved/multicast/cloud-metadata (169.254.169.254) addresses blocked, redirects re-validated hop by hop (max 5 hops), 1 MB response-body cap, connect+read timeouts. Applied to Header Analyzer, URL Scanner, Admin Finder, Technology Detector, CORS Checker and Open Redirect Checker. `--allow-private` is the explicit opt-in for local testing.
- **WHOIS referral validation**: an IANA referral must be a valid public hostname (no literal IPs, must resolve to public addresses); otherwise the built-in TLD server map is used. The raw WHOIS reply is never stored in reports (it can contain registrant PII).
- **JWT Decoder**: oversized `exp`/`iat`/`nbf` values no longer crash the tool (OverflowError caught); malformed tokens fail with a clean error. Signature is still NOT verified — decoding only.
- **CORS Checker**: verdicts are case-insensitive; `Allow-Origin: null` is flagged RISKY.
- **Open Redirect Checker**: schemeless (`https:evil.com`) and userinfo (`user:pass@evil.com`) locations are now detected.
- **Untrusted output escaping**: server-controlled strings (banners, headers, DNS records, ping output) are rendered as plain text in the terminal so they cannot inject Rich markup.

### Fixed
- **DNS Lookup on Termux / Kali NetHunter rootless**: `NoResolverConfiguration` (missing `/etc/resolv.conf`) now falls back to public resolvers (8.8.8.8, 1.1.1.1) with a clear on-screen message, instead of crashing.
- **Bangladesh operator mapping**: the 014 prefix is now correctly identified as Banglalink.
- **Kali install (PEP 668)**: README now documents the virtual-environment install as the default; `--break-system-packages` is not recommended.
- **Header grading**: a CSP with `*`/`unsafe-inline`/`unsafe-eval` scores half marks; HSTS needs `includeSubDomains` for full marks.
- **SPF parsing**: DNS-lookup mechanisms are now counted (RFC 7208 limit of 10).
- **Port Scanner**: socket leaks fixed; `--top1000` documented as the 1000 lowest well-known ports (1–1000).
- **Subdomain Finder**: custom wordlists are capped at 10,000 words; crt.sh URL is properly encoded.
- **SSL Info**: expiry parsing is locale-independent (`email.utils.parsedate_to_datetime`).
- **Plugin discovery**: a broken plugin module is now logged with its name and error instead of failing silently; duplicate slugs are reported.
- **Core reliability**: real DNS timeouts in `resolve_host()`, atomic config writes (temp file + rename), shared IP-lookup helper (no duplication), menu no longer sleeps 0.6s per selection, bare `search` prints usage, dead code removed.
- **Password Generator**: whole-number decimals such as `16.0` are accepted.

### Tests
- Test suite expanded from 99 to **350 tests** (all automated, mocked network only, no live external access). New coverage: SSRF guard and all six protected tools, Termux resolver fallback, JWT malformed/oversized inputs, Bangladesh operators, plugin import failures, CLI arguments, interactive menu + consent flow, report generation and error handling.
- CI now also tests Python 3.9 on Ubuntu 22.04 (the version the project claims to support).

### Changed
- Version bumped to 5.0.2 everywhere. Dependency upper bounds added (`rich<15`, `requests<3`, `dnspython<3`, `phonenumbers<9`, `PyYAML<7`, `pyfiglet<1`).
- Report filenames now include microseconds (two reports in the same second never collide) and report timestamps are UTC.
- README documents the security changes, the supported platforms, and the known limitations honestly.

## [5.0.0] - 2026-12-01 - PREMIUM EDITION

### Added
- **CLI mode**: `isf --tool <slug> -t <target>` for every tool, plus `--list` and `--version`; no arguments still opens the interactive menu.
- **6 new tools**: Hash Identifier, JWT Decoder, WHOIS Lookup, Technology Detector, CORS Misconfiguration Checker, Open Redirect Checker (25 tools total).
- **Report export**: every tool can save JSON, HTML (dark theme) or TXT reports to `~/.isf/reports/` with timestamped filenames; the menu asks `Save report? (j/h/t/n)` after each scan.
- **Plugin auto-discovery**: tools register themselves in `isf/plugins/`; the menu and CLI are generated from the registry.
- **Shared core**: `core/config.py` (`~/.isf/config.yaml`), `core/utils.py` (one `get_public_ip`, one HTTP session with retries), `core/report.py`, `core/logger.py` (`isf.log` + `history.log`).
- **pyproject.toml**: `pip install .` installs a global `isf` command.
- **Menu search/filter** (`/text` or `search text`), `help` command, and 3 themes (`dark`, `hacker`, `minimal`).
- **First-run consent screen** (authorized testing only), saved in the config file.
- **Optional update checker** (GitHub releases, 3-second timeout, fails silently offline).
- **pytest test suite** (automated tests, mocked network — no live network calls) and **GitHub Actions CI** (Python 3.10–3.12; 3.9 is tested on Ubuntu 22.04 since v5.0.2).

### Changed
- **Header Grabber → Security Header Analyzer**: checks HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy and Permissions-Policy; score 0–100, grade A–F, fix suggestion per header.
- **DNS Lookup**: full A/AAAA/MX/NS/TXT/CNAME/SOA via dnspython, plus SPF and DMARC checks.
- **Subdomain Finder**: crt.sh passive source + built-in wordlist + custom `--wordlist` file + wildcard DNS detection + de-duplication.
- **Port Scanner**: custom ranges (`1-1000`), `--top100` / `--top1000` presets, banner grabbing, live progress bar.
- **Admin Panel Finder**: soft-404 detection filters false positives.
- **Phone Info**: now uses the `phonenumbers` library (country, carrier, line type, timezone); falls back to a basic check if the library is missing.
- **IP Pinger**: host input is validated (rejects leading `-` and shell characters) to prevent argument injection.
- Menu stays a clean 2-column layout that fits an 80-column terminal.

### Fixed
- Removed duplicated code: a single `get_public_ip()` and a single HTTP session factory are now shared by all plugins.

## [4.0.4] - 2026-11-30

- 20 modules in 5 categories, Rich menu, pyfiglet banner, `DARK IBRAHIM@ISF` prompt.
- Narrow-screen menu fix (2-column layout) so all numbers 01–20 are visible on a phone.
- pytest suite added (49 automated tests, mocked network).
- MIT license, DARK IBRAHIM branding.
