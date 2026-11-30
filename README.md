<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# IBRAHIM SECURITY FRAMEWORK (ISF) v4.0.4

**Terminal Cybersecurity Toolkit — 20 Modules**

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-4.0.4-red)
![Role](https://img.shields.io/badge/role-Cyber%20Security%20Expert-orange)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech)
[![Facebook](https://img.shields.io/badge/Facebook-DARK%20IBRAHIM-blue?logo=facebook)](https://www.facebook.com/profile.php?id=61580661413217)
[![Telegram](https://img.shields.io/badge/Telegram-@Hunter_1B4H14-blue?logo=telegram)](https://t.me/Hunter_1B4H14)

```
Developer : DARK IBRAHIM
Title     : Cyber Security Expert & Bug Hunter
GitHub    : https://github.com/darkibrahim193-tech
Facebook  : https://www.facebook.com/profile.php?id=61580661413217
Telegram  : https://t.me/Hunter_1B4H14
```

</div>

## What is ISF?

**IBRAHIM SECURITY FRAMEWORK (ISF)** is a modular, terminal-based cybersecurity toolkit for Kali Linux, Termux and any system with Python 3.8+. It packs **20 fully working modules** across 5 categories into one clean menu — network scanning, OSINT, web utilities, security utilities and system info — with a red ASCII banner, a rich bordered menu and the signature `DARK IBRAHIM@ISF` prompt.

## Modules

| No. | Module | Category |
|-----|--------|----------|
| 01 | IP Pinger | Network Scanner |
| 02 | Port Scanner | Network Scanner |
| 03 | DNS Lookup | Network Scanner |
| 04 | Website Header Grabber | Network Scanner |
| 05 | IP Tracker (ip-api.com) | OSINT |
| 06 | My IP Info | OSINT |
| 07 | Phone Number Info | OSINT |
| 08 | Username Search (GitHub) | OSINT |
| 09 | URL Scanner | Web Utilities |
| 10 | Admin Panel Finder | Web Utilities |
| 11 | Subdomain Finder | Web Utilities |
| 12 | SSL Certificate Info | Web Utilities |
| 13 | MD5 Hash Generator | Security Utilities |
| 14 | SHA-256 Hash Generator | Security Utilities |
| 15 | Password Generator | Security Utilities |
| 16 | Base64 Encoder / Decoder | Security Utilities |
| 17 | MAC Address Lookup | Security Utilities |
| 18 | System Info | System Info |
| 19 | Check VPN / Proxy | System Info |
| 20 | Exit Toolkit | System |

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/ibrahim-security-framework.git
cd ibrahim-security-framework
pip install -r requirements.txt
```

## Usage

```bash
python3 main.py
```

Pick a module number from the menu (01–20), enter the target when asked, and press Enter to return to the menu. Press `Ctrl+C` any time to exit cleanly.

## Project Structure

```
ibrahim-security-framework/
├── main.py                 # Banner, menu, prompt, main loop
├── plugins/
│   ├── __init__.py
│   ├── network_tools.py    # Ping, port scan, DNS, headers
│   ├── osint_tools.py      # IP tracker, my IP, phone, username
│   ├── web_tools.py        # URL scan, admin finder, subdomains, SSL
│   ├── security_tools.py   # Hashes, password gen, Base64, MAC
│   └── system_tools.py     # System info, VPN / proxy check
├── requirements.txt
├── requirements-dev.txt  # pytest (for tests only)
├── tests/                # Automated tests (pytest, fully mocked)
│   ├── conftest.py
│   ├── test_main.py
│   ├── test_network_tools.py
│   ├── test_osint_tools.py
│   ├── test_web_tools.py
│   ├── test_security_tools.py
│   └── test_system_tools.py
├── LICENSE
└── README.md
```

## Requirements

- Python 3.8+
- `rich`, `pyfiglet`, `requests` (see `requirements.txt`)

## Running the tests

```bash
pip install -r requirements-dev.txt
python3 -m pytest tests/ -v
```

All tests are mocked — no live network access is needed.

## License and disclaimer

This project is licensed under the [MIT LICENSE](LICENSE).

For educational purposes and authorized security testing only. Only test systems you own or are authorized to test. DARK IBRAHIM is not responsible for any misuse.

<div align="center">

Made by **DARK IBRAHIM** - Cyber Security Expert & Bug Hunter - [GitHub](https://github.com/darkibrahim193-tech) - [Facebook](https://www.facebook.com/profile.php?id=61580661413217) - [Telegram](https://t.me/Hunter_1B4H14)

</div>
