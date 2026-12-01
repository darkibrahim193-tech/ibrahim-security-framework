<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# IBRAHIM SECURITY FRAMEWORK (ISF) v5.0.0 PREMIUM EDITION

**Terminal Cybersecurity Toolkit — 25 Tools, CLI + Menu, Reports**

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-5.0.0-red)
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

**IBRAHIM SECURITY FRAMEWORK (ISF)** is a modular, terminal-based cybersecurity toolkit. Version 5.0.0 PREMIUM EDITION packs **25 fully working tools** across 5 categories into one clean menu — network scanning, OSINT, web utilities, security utilities and system info — with a red ASCII banner, the signature `DARK IBRAHIM@ISF` prompt, a full CLI mode (`isf --tool ...`), JSON/HTML/TXT report export, themes, menu search and a plugin system that discovers new tools automatically.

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
- **Tested** — 99 automated tests (pytest) + GitHub Actions CI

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

### Kali Linux

```bash
git clone https://github.com/darkibrahim193-tech/ibrahim-security-framework.git
cd ibrahim-security-framework
pip install -r requirements.txt
python3 main.py
```

Or install it as a global command:

```bash
pip install .
isf
```

### Termux (Android)

```bash
pkg install python git
git clone https://github.com/darkibrahim193-tech/ibrahim-security-framework.git
cd ibrahim-security-framework
pip install -r requirements.txt
python3 main.py
```

### Windows

```bash
git clone https://github.com/darkibrahim193-tech/ibrahim-security-framework.git
cd ibrahim-security-framework
pip install -r requirements.txt
python main.py
```

Python 3.9 or newer is required.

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
ISF-v5.0.0-Premium/
├── main.py                 # Shim: `python3 main.py` still works
├── pyproject.toml          # pip install . -> global `isf` command
├── requirements.txt
├── logo.jpg
├── isf/
│   ├── __init__.py         # VERSION = "5.0.0"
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
├── tests/                  # pytest test suite (99 tests)
├── .github/workflows/ci.yml
├── LICENSE
├── CHANGELOG.md
├── SECURITY.md
└── CONTRIBUTING.md
```

## Screenshots

### Main menu

![ISF v5.0.0 main menu](docs/screenshot-menu.png)

### Security Header Analyzer — scan result

![Security Header Analyzer scan result](docs/screenshot-scan.png)

## Running the tests

```bash
pip install pytest
python3 -m pytest tests/ -v
```

99 automated tests — the suite runs fully offline, no network access needed.

## License and disclaimer

This project is licensed under the [MIT LICENSE](LICENSE).

For educational purposes and authorized security testing only. Only test systems you own or are authorized to test. DARK IBRAHIM is not responsible for any misuse.

<div align="center">

Made by **DARK IBRAHIM** — Cyber Security Expert & Bug Hunter — [GitHub](https://github.com/darkibrahim193-tech) — [Telegram](https://t.me/Hunter_1B4H14) — [Website](https://darkibrahim193-tech.github.io/)

</div>
