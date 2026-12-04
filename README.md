<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# IBRAHIM SECURITY FRAMEWORK (ISF) v7.9.0 PREMIUM EDITION

**Terminal Cybersecurity Toolkit — 41 Tools, CLI + Menu, Reports**

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-7.9.0-red)
![Tests](https://img.shields.io/badge/tests-pytest-brightgreen)
[![CI](https://github.com/darkibrahim193-tech/ibrahim-security-framework/actions/workflows/ci.yml/badge.svg)](https://github.com/darkibrahim193-tech/ibrahim-security-framework/actions/workflows/ci.yml)
![Role](https://img.shields.io/badge/role-Cyber%20Security%20Expert-orange)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech)
[![Telegram](https://img.shields.io/badge/Telegram-@Hunter_1B4H14-blue?logo=telegram)](https://t.me/Hunter_1B4H14)

```
Developer : DARK IBRAHIM
Title     : Cyber Security Expert & Bug Hunter
GitHub    : https://github.com/darkibrahim193-tech
Telegram  : https://t.me/Hunter_1B4H14
Website   : https://darkibrahim193-tech.github.io/
```

</div>

## What is ISF?

**IBRAHIM SECURITY FRAMEWORK (ISF)** is a modular, terminal-based cybersecurity toolkit. Version 7.9.0 PREMIUM EDITION packs **41 fully working tools** across 6 categories into one clean menu — network scanning, OSINT, web utilities, security utilities, system info and Android Security & Malware Intelligence — with a red ASCII banner, the signature `DARK IBRAHIM@ISF` prompt, a full CLI mode (`isf --tool ...`), JSON/HTML/TXT report export, themes, menu search and a plugin system that discovers new tools automatically.

> **Authorized testing only.** Use ISF only on systems you own or are authorized to test. DARK IBRAHIM is not responsible for any misuse.

## Features

- **41 tools** in 6 categories (see the table below)
- **Interactive menu** with search/filter (`/text` or `search text`), `help` command and 3 themes (`dark`, `hacker`, `minimal`)
- **CLI mode** — run any tool without the menu: `isf --tool port-scan -t example.com --ports 1-1000 --json`
- **Report export** — save any result as JSON, HTML (dark theme) or TXT in `~/.isf/reports/` with a timestamped filename
- **Plugin auto-discovery** — drop a module into `isf/plugins/` and it appears in the menu automatically
- **Upgraded tools** — security header grading (A–F), full DNS + SPF/DMARC, crt.sh subdomains with wildcard detection, port scan with banner grabbing and progress bar, soft-404 filtering for the admin finder, `phonenumbers`-based phone info
- **New tools** — Hash Identifier, JWT Decoder, WHOIS, Technology Detector, CORS Checker, Open Redirect Checker
- **Android Security & Malware Intelligence (v7.8.0)** — 7 new defensive tools: RAT Detection, APK Analysis, Network Threat Monitor, C2 IOC Intelligence, Device Security Audit, Forensic Log Analysis and Malware Sample Quarantine (see below)
- **First-run consent screen** and an optional update checker (fails silently when offline)
- **Small-screen friendly** — clean 2-column menu that fits an 80-column terminal
- **SSRF protection (v5.0.2)** — every URL-fetching tool validates the target before requesting: loopback, private, link-local and cloud-metadata addresses are blocked, redirects are re-validated, responses are capped at 1 MB. Use `--allow-private` only for testing your own local services.
- **Tested** — 680 automated tests (pytest) + GitHub Actions CI

## What's new in v7.9.0

Six new ethical power tools (38 total, Exit is now 39) plus three network tools (41 total, Exit is now 42). All defensive / authorized-testing only — nothing here attacks anyone or fakes a result.

- **Website Vulnerability Scanner** (`vuln-scan`): version-aware technology detection plus a real NVD CVE lookup (8s pause between NVD calls, public rate limit). Score 0-100 + grade A+-F. Listed CVEs are candidates from NVD keyword search, not proof — confirm they apply to the exact version.
- **Google Dorking Query Builder** (`dorking`): builds Google dork queries (`site:`, `filetype:`, `inurl:`, `intitle:`) and search links for a domain + optional keyword. It never scrapes Google.
- **Image EXIF Analyzer** (`exif-analyze`): reads EXIF/GPS metadata from a local image file with the standard library only (no upload, no Pillow needed) and scores the privacy risk. Warns that GPS data is sensitive.
- **Instagram & Username OSINT** (`username-osint`): checks a username on public profiles (GitHub, GitLab, X, Instagram, Reddit, YouTube, TikTok) with no login and no private data. A platform that blocks the check is reported as blocked, never guessed.
- **SQLi / XSS Checker** (`sqli-xss`, menu 24): professional upgrade — Web Input Discovery and SQL Injection Assessment Engine. Discovers GET query parameters (duplicates preserved), HTML forms (GET + POST, same host only) and JSON inputs; assesses with DB-error patterns, baseline comparison, boolean differential analysis and measured response-time anomalies (no SLEEP()/BENCHMARK() payload is ever sent). Same-host scope enforcement, explicit authorization, 0.3s rate limiting, max 60 requests per scan, coverage reporting (discovered / assessed / skipped / failed, coverage %), and JSON/HTML/TXT reports with confidence (0-100) and Medium severity at most. Findings are always POTENTIAL CANDIDATE, never a verified vulnerability — confirm by hand. See `docs/sqli-xss.md` and the report examples in `docs/sqli-xss-examples/`.
- **Password Strength & Hash Audit** (`pass-audit`): fully offline entropy/strength estimate and a dictionary check of your own hash against a small built-in common-password list. Your password is never printed in full and nothing leaves the machine.

Tools are numbered 01-41 in menu order, sequentially by category: Network Scanner 01-07, OSINT 08-15, Web Utilities 16-24, Security Utilities 25-32, System Info 33-34, Android Security 35-41 (Exit is 42).

- **Port Scanner: protocol-aware banner grabbing**: open ports now report a real banner per protocol — HTTP sends a minimal HEAD (limited GET only when HEAD gives nothing, reads capped at 4 KB), HTTPS does a TLS handshake with certificate verification ON (TLS version + certificate subject/issuer/expiry extracted; a bad cert is rejected, a local CA can be trusted with `--cafile`), SSH reads the server identification line, FTP/SMTP/POP3/IMAP read the server greeting, other ports keep the passive read. Every port shows a banner status (Banner Retrieved / No Banner Returned / Timeout / Protocol Mismatch / Connection Closed) plus Protocol and Response Status columns, and the summary counts are unchanged. An empty banner is never treated as proof of insecurity. Timeouts are configurable (`--connect-timeout`, `--read-timeout`).


- **DNS Resolution Time** (`dns-timing`): times real DNS queries (3 samples, cache disabled) in milliseconds, per-query times + average, and names the resolver used (system or fallback; falls back to timing the system stub resolver, and says so, where direct DNS is blocked).
- **IPv4 / IPv6 Detection** (`ip-version`): lists the real IPv4 and IPv6 addresses a host resolves to, says dual-stack / IPv4-only / IPv6-only, and tests which protocol is actually reachable (TCP 443, then 80).
- **Network Quality Classification** (`net-quality`): measures real latency (ICMP ping, 4 samples; TCP connect timing when ping is unavailable) and packet loss, then grades Excellent / Good / Fair / Poor with the thresholds printed next to the grade — never a grade with no data behind it.
- **Port Scanner fix**: the prompt now explains in one place that "1000" means only port 1000 and "1-1000" means ports 1 to 1000; the parsed port list is shown before scanning; bad input is rejected with a message naming the problem and the correct format; each port is now reported as open / closed / filtered / unreachable / unknown (from the connect errno — never guessed); the summary counts are in the printed summary and in the ToolResult, so JSON, HTML and TXT reports all carry them. Banner grabbing is still open-ports only.
- **Vulnerability Scanner fix**: NVD lookups now use a no-retry session — on a shared IP NVD rate-limits (HTTP 429) and retrying stalled the scan for minutes; a rate-limited NVD is now reported honestly as "unavailable" and the scan finishes.


- **Authorization prompt (MD's request)**: every tool that contacts an external target now asks first. In the menu, before the tool runs, ISF asks "[?] Do you have authorization to test <target>? (y/n): " — answering anything but y/yes aborts that tool and returns to the menu. In CLI mode the same tools refuse to run without `--authorize` (exit code 1). Purely local tools (MD5, SHA-256, Password Generator, Base64, Hash Identifier, JWT Decoder, System Info, Password Audit, EXIF Analyzer, Dorking Builder and the Android file-analysis tools) need no prompt and no flag. This is in addition to the existing first-run consent, not a replacement.


## What's new in v7.8.0

- **ISF ANDROID SECURITY & MALWARE INTELLIGENCE** — a new subsystem with 7 defensive tools (32 tools total, 6 categories). All analysis is static and offline: APKs are inspected without executing them, logs and device reports are read-only, and quarantined samples are copied, never run.
  - **RAT Detection** (`rat-detect`) — scores an APK's RAT/spyware indicator profile from permissions, components and package name (risk 0–100, grade A+–F).
  - **APK Security Analysis** (`apk-analyze`) — ZIP integrity, SHA-256, plain-XML or binary-AXML manifest inspection, permission risk classification, certificate metadata (presence only — verification needs a keystore), suspicious components.
  - **Android Network Threat Monitor** (`net-monitor`) — analyses supplied connection records/domains for C2 indicators: IOC matches, suspicious ports, direct-IP connections, DGA-like domains.
  - **C2 Indicator Intelligence** (`c2-ioc`) — matches observables (domains, IPs, SHA-256 hashes, URLs, ports) against configurable JSON IOC rules (`--ioc-file`; bundled default rules are generic patterns + labelled examples, not a live feed).
  - **Android Device Security Audit** (`device-audit`) — audits a supplied device JSON report: root indicators, ADB/developer options, screen lock, encryption, unknown sources, Android version, risky apps.
  - **Android Forensic Log Analysis** (`forensic-log`) — parses logcat/syslog logs, flags suspicious events, builds a timeline and preserves evidence metadata (SHA-256, line count, time range).
  - **Malware Sample Quarantine** (`quarantine`) — safely isolates a sample (copy by default, SHA-256 verified, audit-logged) with list / verify / restore controls. Quarantined files are never executed.
- **No new dependencies** — the Android subsystem uses only the Python standard library.
- **Version 7.9.0 everywhere**; ISF stays completely free (MIT) through v8.0.8 — no paid tiers, no license activation, no feature restrictions.
- **Tests expanded from 350 to 416** (66 new Android tests + registry updates).

## What's new in v5.0.2

- **SSRF protection** on all six URL-fetching tools (Header Analyzer, URL Scanner, Admin Finder, Technology Detector, CORS Checker, Open Redirect Checker) — centralized `safe_fetch()` with DNS resolution, redirect re-validation, hop and body-size limits.
- **DNS Lookup works on Termux / Kali NetHunter rootless** — when the system resolver cannot be configured (no `/etc/resolv.conf`), ISF falls back to public resolvers (8.8.8.8, 1.1.1.1) and tells you it did.
- **JWT Decoder** no longer crashes on oversized `exp`/`iat`/`nbf` values; malformed tokens fail cleanly. The decoder still only decodes — the signature is **NOT** verified.
- **Bangladesh operator fix** — the 014 prefix is now correctly identified as Banglalink.
- **Kali install fixed (PEP 668)** — the recommended install now uses a virtual environment; bare `pip install` is refused on modern Kali/Debian.
- **Reliability** — real DNS timeouts, atomic config writes, shared IP-lookup code, plugin import failures are logged instead of swallowed, untrusted terminal output is escaped.
- **Security** — the update checker and every other network call use HTTPS; WHOIS referrals are validated and the raw reply (which can contain registrant PII) is never stored in reports.

## Tools

| No. | Tool | Category | What it does |
|-----|------|----------|--------------|
| 01 | IP Pinger | Network Scanner | Ping a host (ICMP + TCP fallback), input validated against injection |
| 02 | Port Scanner | Network Scanner | Custom ranges, top-100/top-1000, banner grabbing, progress bar |
| 03 | DNS Lookup | Network Scanner | A/AAAA/MX/NS/TXT/CNAME/SOA + SPF & DMARC check |
| 04 | Security Header Analyzer | Network Scanner | Grade security headers (HSTS, CSP, XFO...) A-F |
| 05 | DNS Resolution Time | Network Scanner | Real DNS resolution time in ms (per-query + average) |
| 06 | IPv4 / IPv6 Detection | Network Scanner | IPv4/IPv6 addresses, dual-stack status and reachability |
| 07 | Network Quality Classification | Network Scanner | Latency + loss, graded Excellent/Good/Fair/Poor |
| 08 | IP Tracker | OSINT | Geolocation, ISP and map link for a public IP |
| 09 | My IP Info | OSINT | Local, LAN and public IP with ISP info |
| 10 | Phone Info | OSINT | Country, carrier, line type, timezone (`phonenumbers`) |
| 11 | Username Search (GitHub) | OSINT | Check a username on GitHub, show profile |
| 12 | WHOIS Lookup | OSINT | Registrar, creation/expiry dates, name servers |
| 13 | Google Dorking Query Builder | OSINT | Google dork queries + search links for a domain (no scraping) |
| 14 | Image EXIF Analyzer | OSINT | EXIF/GPS metadata from a local image, privacy risk score (no upload) |
| 15 | Instagram & Username OSINT | OSINT | Username check on public profiles, no login (blocked = reported) |
| 16 | URL Scanner | Web Utilities | Up/down, status code, response time, server header |
| 17 | Admin Panel Finder | Web Utilities | Common admin paths with soft-404 filtering |
| 18 | Subdomain Finder | Web Utilities | crt.sh + wordlist (+ custom wordlist), wildcard detection |
| 19 | SSL Certificate Info | Web Utilities | Subject, issuer, expiry date, days left, SANs |
| 20 | Technology Detector | Web Utilities | CMS, frameworks and servers from headers + HTML |
| 21 | CORS Misconfiguration Checker | Web Utilities | Reflected-origin / wildcard CORS verdict |
| 22 | Open Redirect Checker | Web Utilities | Tests common redirect parameters for open redirects |
| 23 | Website Vulnerability Scanner | Web Utilities | Tech detection + real NVD CVE lookup, score 0-100 + grade |
| 24 | SQLi / XSS Checker | Web Utilities | Input discovery (GET/forms/JSON) + SQLi/XSS assessment, coverage + confidence, candidates only |
| 25 | MD5 Hash Generator | Security Utilities | MD5 hash of any text |
| 26 | SHA-256 Hash Generator | Security Utilities | SHA-256 hash of any text |
| 27 | Password Generator | Security Utilities | Strong random password, 8–64 chars |
| 28 | Base64 Encoder / Decoder | Security Utilities | Encode / decode Base64 |
| 29 | MAC Address Lookup | Security Utilities | Vendor (OUI) lookup for a MAC address |
| 30 | Hash Identifier | Security Utilities | Identify MD5, SHA-1, SHA-256, SHA-512, bcrypt, Argon2... |
| 31 | JWT Decoder | Security Utilities | Decode JWT header/payload (signature NOT verified) |
| 32 | Password Strength & Hash Audit | Security Utilities | Offline password strength + hash audit, common-password dictionary check |
| 33 | System Info | System Info | OS, CPU, Python version, host details |
| 34 | Check VPN / Proxy | System Info | VPN/proxy heuristic via public IP and ISP data |
| 35 | Android RAT Detection | Android Security & Malware Intelligence | RAT/spyware indicator scoring for an APK (static) |
| 36 | APK Security Analysis | Android Security & Malware Intelligence | Manifest, permissions, certificate, ZIP integrity |
| 37 | Android Network Threat Monitor | Android Security & Malware Intelligence | C2 indicators in supplied connections/domains |
| 38 | C2 Indicator Intelligence | Android Security & Malware Intelligence | IOC matching (domains, IPs, hashes, URLs, ports) |
| 39 | Android Device Security Audit | Android Security & Malware Intelligence | Device posture from a supplied JSON report |
| 40 | Android Forensic Log Analysis | Android Security & Malware Intelligence | Suspicious events, timeline, evidence metadata |
| 41 | Malware Sample Quarantine | Android Security & Malware Intelligence | Safe sample isolation (copy, SHA-256 verified) |

**System command:** `42` — Exit Toolkit (quit ISF). This is a menu command, not a security tool.

## Installation

ISF is **completely free** — no paid version, no license key, no feature locks.

### Recommended install — virtual environment (all Linux)

Modern Kali and Debian refuse a bare `pip install` (PEP 668 — the system Python is externally managed). The safe way is a virtual environment. No root access is needed.

```bash
git clone https://github.com/darkibrahim193-tech/ibrahim-security-framework.git
cd ibrahim-security-framework
```

```bash
python3 -m venv .venv
```

```bash
source .venv/bin/activate
```

```bash
pip install -r requirements.txt
```

```bash
python3 main.py
```

Or install it as a command inside the same environment:

```bash
pip install .
```

```bash
isf
```

> Do **not** use `pip install --break-system-packages` — it can break your system Python. The virtual environment above is the supported method. If your system Python refuses `python3 -m venv`, install the venv package for your distro first (`sudo apt install python3-venv` on Kali/Debian, `sudo pacman -S python-virtualenv` on Arch).

### Termux / Kali NetHunter rootless (Android, ARM64)

```bash
pkg install python git
```

```bash
git clone https://github.com/darkibrahim193-tech/ibrahim-security-framework.git
```

```bash
cd ibrahim-security-framework
```

```bash
python3 -m venv .venv
```

```bash
source .venv/bin/activate
```

```bash
pip install -r requirements.txt
```

```bash
python3 main.py
```

Termux has no `/etc/resolv.conf`, so the DNS Lookup tool automatically uses public resolvers (8.8.8.8 / 1.1.1.1) there — no root needed.

### Windows

```bash
git clone https://github.com/darkibrahim193-tech/ibrahim-security-framework.git
cd ibrahim-security-framework
pip install -r requirements.txt
python main.py
```

Python 3.9 or newer is required.

### Platforms

| Platform | Status |
|---|---|
| Kali Linux (x86_64) | Supported — use the virtual-environment install above |
| Debian-based Linux (x86_64) | Supported — same install |
| Arch Linux (x86_64) | Supported — same install |
| Termux on Android (ARM64/aarch64) | Supported — see the Termux section |
| Kali NetHunter rootless (Android) | Supported — DNS Lookup uses the public-resolver fallback |
| Linux x86_64 (other distros) | Supported — same install |
| Windows | Supported — see the Windows section |

Only the platforms in this table were actually tested (Linux x86_64 in a virtual environment; Termux behaviour is covered by automated tests for the resolver fallback, not by a live Termux run). If you run ISF on another platform and it works, please let us know.

### Optional dependencies

`PyYAML` and `phonenumbers` are optional. If they are missing, ISF still runs: the config file is read with a small built-in parser, and Phone Info falls back to a basic check (country + operator for Bangladeshi numbers). Install them for the full experience:

```bash
pip install PyYAML phonenumbers
```

## Usage

### Interactive menu

```bash
python3 main.py
```

Pick a tool number (01–32), enter the target when asked, and press Enter to return to the menu. After a scan you are asked `Save report? (j/h/t/n)` — `j` = JSON, `h` = HTML, `t` = TXT, `n` = no. Reports are saved in `~/.isf/reports/`.

Menu shortcuts: `/text` or `search text` filters the menu, `help` shows help, `theme hacker` changes the theme, `q` quits.

### CLI mode

```bash
isf --list
isf --version
isf --tool port-scan -t example.com --ports 1-1000 --json
isf --tool port-scan -t example.com --top100 --banner
isf --tool dns-lookup -t example.com
isf --tool header-analyzer -t https://example.com --html
isf --tool subdomain-finder -t example.com --wordlist mywords.txt
isf --tool url-scan -t http://127.0.0.1:8000 --allow-private
isf --tool hash-id --hash 5d41402abc4b2a76b9719d911017c592
isf --tool jwt-decode --token eyJhbGciOi...
isf --tool md5 --text hello
isf --tool password-gen --length 24
isf --tool base64 --mode encode --text hello
isf --tool apk-analyze --file sample.apk
isf --tool rat-detect --file sample.apk
isf --tool net-monitor --file connections.txt
isf --tool c2-ioc -t evil.example.com --ioc-file my-iocs.json
isf --tool device-audit --file device.json
isf --tool forensic-log --file logcat.txt
isf --tool quarantine --file sample.apk --mode quarantine --quarantine-dir ./quarantine
```

## Configuration

ISF keeps its settings in `~/.isf/config.yaml`:

```yaml
theme: dark            # dark | hacker | minimal
timeout: 10            # network timeout in seconds
threads: 20            # threads for parallel scans
report_dir: ~/.isf/reports
consent_accepted: false
update_check: true
```

Run history is kept in `~/.isf/history.log` and the session log in `~/.isf/isf.log`.

## Project Structure

```
ISF-v7.8.0/
├── main.py                 # Shim: `python3 main.py` still works
├── pyproject.toml          # pip install . -> global `isf` command
├── requirements.txt
├── requirements-dev.txt    # pytest + coverage (development only)
├── logo.jpg
├── isf/
│   ├── __init__.py         # VERSION = "7.9.0"
│   ├── __main__.py
│   ├── main.py             # Menu + CLI entry point
│   ├── core/
│   │   ├── config.py       # ~/.isf/config.yaml
│   │   ├── utils.py        # Shared session, get_public_ip, validators
│   │   ├── report.py       # JSON / HTML / TXT report export
│   │   └── logger.py       # isf.log + history.log
│   ├── android/          # Android Security & Malware Intelligence engines
│   │   ├── rat_detect.py   # RAT / spyware indicator engine
│   │   ├── apk_analyze.py  # APK manifest, permissions, certificate
│   │   ├── net_monitor.py  # Connection / DNS threat analysis
│   │   ├── c2_ioc.py       # IOC matching engine + default rules
│   │   ├── device_audit.py # Device posture audit
│   │   ├── forensic_log.py # Log analysis + evidence metadata
│   │   ├── quarantine.py   # Safe sample isolation
│   │   └── data/default_iocs.json
│   └── plugins/
│       ├── __init__.py     # Registry + auto-discovery
│       ├── network.py      # Ping, port scan, DNS, header analyzer
│       ├── osint.py        # IP tracker, my IP, phone, username
│       ├── web.py          # URL scan, admin finder, subdomains, SSL
│       ├── security.py     # Hashes, password, Base64, MAC, hash-id, JWT
│       ├── system.py       # System info, VPN check
│       ├── new_tools.py    # WHOIS, tech detector, CORS, open redirect
│       └── android.py      # 7 Android tools (menu numbers 35-41)
├── tests/                  # pytest test suite (680 tests)
├── .github/workflows/ci.yml
├── LICENSE
├── CHANGELOG.md
├── SECURITY.md
└── CONTRIBUTING.md
```

## Screenshots

### Main menu

![ISF main menu](docs/screenshot-menu.png)

### Security Header Analyzer — scan result

![Security Header Analyzer scan result](docs/screenshot-scan.png)

## Running the tests

```bash
pip install -r requirements-dev.txt
```

```bash
python3 -m pytest tests/ -v
```

680 automated tests — the suite runs fully offline, no network access needed.

## Known limitations

Honest notes, so you know what ISF can and cannot do:

- **These are learning tools, not enterprise scanners.** ISF does not replace Nmap, Burp Suite, nuclei or a professional vulnerability scanner. Its checks are simple on purpose.
- **Port scan presets** — `--top1000` scans the 1000 lowest well-known ports (1–1000), not a ranked "top 1000" list.
- **SSRF protection** — `safe_fetch()` resolves the hostname immediately before each request and re-validates after every redirect, but it does not pin the TCP connection to the validated IP. A DNS record that changes between the validation and the connection (DNS rebinding) is a small residual window; the guard makes it hard, not impossible.
- **`--allow-private` disables the SSRF guard for that run** — only use it for your own local services (e.g. `http://127.0.0.1:8000`).
- **Phone Info without `phonenumbers`** — falls back to a basic check (country + Bangladeshi operator only); install `phonenumbers` for carrier and line-type details.
- **DNS Lookup on Termux** uses public resolvers (8.8.8.8 / 1.1.1.1) — your DNS queries go to Google/Cloudflare in that case.
- **Username Search** only checks GitHub.
- **VPN check** is a basic heuristic (hosting/proxy flags from a free IP lookup), not proof of VPN use.
- **Tests are automated with mocked network calls** — they prove the logic works, but they do not replace testing against a real target you own.
- **Android tools are static, offline analysis.** They inspect files you supply; they do not connect to, scan or control a live device, and they cannot install, run or remove apps.
- **RAT / IOC matches are indicators, not proof.** A legitimate device-management, parental-control or accessibility app can share indicators with spyware. Judge every finding by its evidence.
- **Binary AndroidManifest (AXML)** is analysed from its string pool only; full binary-XML attribute parsing is not implemented and is reported as such.
- **APK certificate presence is not verification.** A signature file being present does not mean the signature is valid — verification needs the signer's keystore.
- **Bundled IOC rules are generic patterns + labelled examples, not a live threat feed.** Load your own feed with `--ioc-file` for real operations.
- **Kali / Termux / NetHunter Rootless / ARM64** — the v7.8.0 Android subsystem was verified on Python 3.12 in the build environment only; verify on your own device before relying on it there.

## License and disclaimer

This project is licensed under the [MIT LICENSE](LICENSE).

For educational purposes and authorized security testing only. Only test systems you own or are authorized to test. DARK IBRAHIM is not responsible for any misuse.

<div align="center">

Made by **DARK IBRAHIM** — Cyber Security Expert & Bug Hunter — [GitHub](https://github.com/darkibrahim193-tech) — [Telegram](https://t.me/Hunter_1B4H14) — [Website](https://darkibrahim193-tech.github.io/)

</div>
