<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# IBRAHIM SECURITY FRAMEWORK (ISF) v5.0.2 PREMIUM EDITION

**Terminal Cybersecurity Toolkit — 25 Tools, CLI + Menu, Reports**

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-5.0.2-red)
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

**IBRAHIM SECURITY FRAMEWORK (ISF)** is a modular, terminal-based cybersecurity toolkit. Version 5.0.2 PREMIUM EDITION packs **25 fully working tools** across 5 categories into one clean menu — network scanning, OSINT, web utilities, security utilities and system info — with a red ASCII banner, the signature `DARK IBRAHIM@ISF` prompt, a full CLI mode (`isf --tool ...`), JSON/HTML/TXT report export, themes, menu search and a plugin system that discovers new tools automatically.

> **Authorized testing only.** Use ISF only on systems you own or are authorized to test. DARK IBRAHIM is not responsible for any misuse.

## Features

- **25 tools** in 5 categories (see the table below)
- **Interactive menu** with search/filter (`/text` or `search text`), `help` command and 3 themes (`dark`, `hacker`, `minimal`)
- **CLI mode** — run any tool without the menu: `isf --tool port-scan -t example.com --ports 1-1000 --json`
- **Report export** — save any result as JSON, HTML (dark theme) or TXT in `~/.isf/reports/` with a timestamped filename
- **Plugin auto-discovery** — drop a module into `isf/plugins/` and it appears in the menu automatically
- **Upgraded tools** — security header grading (A–F), full DNS + SPF/DMARC, crt.sh subdomains with wildcard detection, port scan with banner grabbing and progress bar, soft-404 filtering for the admin finder, `phonenumbers`-based phone info
- **New tools** — Hash Identifier, JWT Decoder, WHOIS, Technology Detector, CORS Checker, Open Redirect Checker
- **First-run consent screen** and an optional update checker (fails silently when offline)
- **Small-screen friendly** — clean 2-column menu that fits an 80-column terminal
- **SSRF protection (v5.0.2)** — every URL-fetching tool validates the target before requesting: loopback, private, link-local and cloud-metadata addresses are blocked, redirects are re-validated, responses are capped at 1 MB. Use `--allow-private` only for testing your own local services.
- **Tested** — 350 automated tests (pytest) + GitHub Actions CI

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
| 04 | Security Header Analyzer | Network Scanner | HSTS, CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy — score 0–100, grade A–F |
| 05 | IP Tracker | OSINT | Geolocation, ISP and map link for an IP |
| 06 | My IP Info | OSINT | Local, LAN and public IP with ISP info |
| 07 | Phone Info | OSINT | Country, carrier, line type, timezone (`phonenumbers`) |
| 08 | Username Search (GitHub) | OSINT | Check a username on GitHub, show profile |
| 09 | WHOIS Lookup | OSINT | Registrar, creation/expiry dates, name servers |
| 10 | URL Scanner | Web Utilities | Up/down, status code, response time, server header |
| 11 | Admin Panel Finder | Web Utilities | Common admin paths with soft-404 filtering |
| 12 | Subdomain Finder | Web Utilities | crt.sh + wordlist (+ custom wordlist), wildcard detection, de-duplicated |
| 13 | SSL Certificate Info | Web Utilities | Subject, issuer, expiry date, days left, SANs |
| 14 | Technology Detector | Web Utilities | CMS, frameworks and servers from headers + HTML |
| 15 | CORS Misconfiguration Checker | Web Utilities | Reflected-origin / wildcard CORS verdict |
| 16 | Open Redirect Checker | Web Utilities | Tests common redirect parameters for open redirects |
| 17 | MD5 Hash Generator | Security Utilities | MD5 hash of any text |
| 18 | SHA-256 Hash Generator | Security Utilities | SHA-256 hash of any text |
| 19 | Password Generator | Security Utilities | Strong random password, 8–64 chars |
| 20 | Base64 Encoder / Decoder | Security Utilities | Encode / decode Base64 |
| 21 | MAC Address Lookup | Security Utilities | Vendor (OUI) lookup for a MAC address |
| 22 | Hash Identifier | Security Utilities | Identify MD5, SHA-1, SHA-256, SHA-512, bcrypt, Argon2... |
| 23 | JWT Decoder | Security Utilities | Decode JWT header/payload (signature NOT verified) |
| 24 | System Info | System Info | OS, CPU, Python version, host details |
| 25 | Check VPN / Proxy | System Info | VPN/proxy heuristic via public IP and ISP data |

**System command:** `26` — Exit Toolkit (quit ISF). This is a menu command, not a security tool.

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

Pick a tool number (01–25), enter the target when asked, and press Enter to return to the menu. After a scan you are asked `Save report? (j/h/t/n)` — `j` = JSON, `h` = HTML, `t` = TXT, `n` = no. Reports are saved in `~/.isf/reports/`.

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
ISF-v5.0.2/
├── main.py                 # Shim: `python3 main.py` still works
├── pyproject.toml          # pip install . -> global `isf` command
├── requirements.txt
├── requirements-dev.txt    # pytest + coverage (development only)
├── logo.jpg
├── isf/
│   ├── __init__.py         # VERSION = "5.0.2"
│   ├── __main__.py
│   ├── main.py             # Menu + CLI entry point
│   ├── core/
│   │   ├── config.py       # ~/.isf/config.yaml
│   │   ├── utils.py        # Shared session, get_public_ip, validators
│   │   ├── report.py       # JSON / HTML / TXT report export
│   │   └── logger.py       # isf.log + history.log
│   └── plugins/
│       ├── __init__.py     # Registry + auto-discovery
│       ├── network.py      # Ping, port scan, DNS, header analyzer
│       ├── osint.py        # IP tracker, my IP, phone, username
│       ├── web.py          # URL scan, admin finder, subdomains, SSL
│       ├── security.py     # Hashes, password, Base64, MAC, hash-id, JWT
│       ├── system.py       # System info, VPN check
│       └── new_tools.py    # WHOIS, tech detector, CORS, open redirect
├── tests/                  # pytest test suite (338 tests)
├── .github/workflows/ci.yml
├── LICENSE
├── CHANGELOG.md
├── SECURITY.md
└── CONTRIBUTING.md
```

## Screenshots

### Main menu

![ISF v5.0.2 main menu](docs/screenshot-menu.png)

### Security Header Analyzer — scan result

![Security Header Analyzer scan result](docs/screenshot-scan.png)

## Running the tests

```bash
pip install -r requirements-dev.txt
```

```bash
python3 -m pytest tests/ -v
```

350 automated tests — the suite runs fully offline, no network access needed.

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

## License and disclaimer

This project is licensed under the [MIT LICENSE](LICENSE).

For educational purposes and authorized security testing only. Only test systems you own or are authorized to test. DARK IBRAHIM is not responsible for any misuse.

<div align="center">

Made by **DARK IBRAHIM** — Cyber Security Expert & Bug Hunter — [GitHub](https://github.com/darkibrahim193-tech) — [Telegram](https://t.me/Hunter_1B4H14) — [Website](https://darkibrahim193-tech.github.io/)

</div>
