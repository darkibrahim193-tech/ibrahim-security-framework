# Changelog

All notable changes to the IBRAHIM SECURITY FRAMEWORK (ISF) are documented here.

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
