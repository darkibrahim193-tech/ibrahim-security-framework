<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# IBRAHIM SECURITY FRAMEWORK (ISF) v8.0.0 PREMIUM EDITION

**Terminal Cybersecurity Toolkit — 60 Tools, CLI + Menu, Reports**

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-Free%20Use-green)
![Version](https://img.shields.io/badge/version-8.0.0-red)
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

**IBRAHIM SECURITY FRAMEWORK (ISF)** is a modular, terminal-based cybersecurity toolkit. Version 8.0.0 PREMIUM EDITION packs **60 fully working tools** across 8 categories into one clean menu — network scanning, OSINT, web utilities, security utilities, system info, Android Security & Malware Intelligence, Advanced Web Security and Advanced Information Gathering — with a red ASCII banner, the signature `DARK IBRAHIM@ISF` prompt, a full CLI mode (`isf --tool ...`), JSON/HTML/TXT/PDF/SARIF report export with CVSS/CWE findings and an evidence bundle, themes, menu search and a plugin system that discovers new tools automatically.

> **Authorized testing only.** Use ISF only on systems you own or are authorized to test. DARK IBRAHIM is not responsible for any misuse.

## Features

- **60 tools** in 8 categories (see the table below)
- **Interactive menu** with search/filter (`/text` or `search text`), `help` command and 3 themes (`dark`, `hacker`, `minimal`)
- **CLI mode** — run any tool without the menu: `isf --tool port-scan -t example.com --ports 1-1000 --json`
- **Report export** — save any result as JSON, HTML (dark theme), TXT, PDF, SARIF 2.1.0 or an evidence bundle in `~/.isf/reports/` with a timestamped filename; findings carry curated CVSS v3.1 scores and CWE mappings, evidence is redacted and SHA-256 indexed (see `docs/professional-reporting.md`)
- **Plugin auto-discovery** — drop a module into `isf/plugins/` and it appears in the menu automatically
- **Upgraded tools** — security header grading (A–F), full DNS + SPF/DMARC, crt.sh subdomains with wildcard detection, port scan with banner grabbing and progress bar, soft-404 filtering for the admin finder, `phonenumbers`-based phone info
- **Option 17 professional upgrade** — Website Availability & Connectivity Analyzer (DNS IPv4/IPv6, TCP, verified TLS/certificate, HTTP status/headers/content type, redirect chain, alternate HTTP/HTTPS scheme and detailed error classification) integrated with passive-first Admin Panel Discovery (homepage links/forms, robots.txt, sitemap.xml, referenced JavaScript, CMS detection for WordPress/Joomla/Drupal/Magento/Laravel/Django/cPanel/Plesk, conservative common paths, confidence and professional classifications). See `docs/option17-availability-admin-discovery.md`.
- **New tools** — Hash Identifier, JWT Decoder, WHOIS, Technology Detector, CORS Checker, Open Redirect Checker
- **Android Security & Malware Intelligence (v7.8.0)** — 7 new defensive tools: RAT Detection, APK Analysis, Network Threat Monitor, C2 IOC Intelligence, Device Security Audit, Forensic Log Analysis and Malware Sample Quarantine (see below)
- **First-run consent screen** and an optional update checker (fails silently when offline)
- **Small-screen friendly** — clean 2-column menu that fits an 80-column terminal
- **SSRF protection** — every URL-fetching tool validates the target before requesting: loopback, private, link-local and cloud-metadata addresses are blocked, the connection is pinned to the validated IP address (Host header, TLS SNI and certificate check keep the original hostname), redirects are re-validated and re-pinned hop by hop, and responses are capped at 1 MB. Use `--allow-private` only for testing your own local services.
- **Tested** — 1591 automated tests (pytest) + GitHub Actions CI
- **Quality Assurance (Phase 6)** — offline device self-check (`isf --self-check`: Python, dependencies, terminal, core modules, 60 tools, report rendering, SSRF/scope guards; one command on NetHunter/ARM64, no network), DNS-layer scope enforcement (subdomain/DNS names outside the declared scope are refused before the resolver is touched), full framework security audit fixes, CI matrix Python 3.9-3.13 with lint and tag ZIP packaging. See `docs/quality-assurance.md`.
- **Framework Engine (Phase 5)** — scan profiles (`--profile quick|standard|deep`, custom `--profile-file` JSON), scope manager enforced at the fetch layer (`--scope-host`/`--scope-path`/`--scope-exclude-path`/`--scope-file`, request budget + rate limit; out-of-scope and redirect-leaving-scope refused before any network contact), local automation API (`--api`, 127.0.0.1 by default, token required on every endpoint), and local plugin management (`--plugin-list/info/enable/disable/run`, manifest + SHA-256, disabled plugins never imported, example plugin included disabled). See `docs/framework-engine.md`.
- **Professional Reporting (Phase 4)** — one scan exports JSON/HTML/TXT/PDF/SARIF + evidence bundle from the same finding list; curated CVSS v3.1 + CWE per finding type, SARIF rules/results for CI, stdlib-only PDF with executive summary, redacted SHA-256 evidence index. See `docs/professional-reporting.md`.
- **Advanced Web Security (Phase 2)** — API security + passive CSRF analysis and two-account IDOR/BOLA inside `vuln-scan` (`--advanced-web`, `--idor-url`/`--account-a`/`--account-b`), SSTI detection and advanced XSS analysis inside `sqli-xss` (`--advanced-web`). Authorization-gated, GET-only, candidate findings with evidence. See `docs/advanced-web.md`.
- **Advanced Web Security pack v2.0.2 (tools 42-51)** — ten professional analyzers in their own menu category: SQLi, XSS, CSRF, IDOR/BOLA, SSRF, SSTI, Path Traversal, Smuggling Config, Misconfig and API Security. Detection only, authorization-gated, standard library only, with a local lab and self-test (`python3 web_security_self_test.py`). CLI: `isf --tool adv-sqli -t URL --authorize` (cookies via `--cookie`/`--second-cookie`). See `docs/advanced-web-security-pack.md`.
- **Advanced Information Gathering (tools 52-60)** — nine deeper information-gathering tools in their own menu category: SpiderFoot Integration (import a JSON/CSV export or run an installed SpiderFoot), Subdomain Discovery (crt.sh + extended wordlist, wildcard detection, takeover candidate signals), DNS Enumeration (full record set, SPF/DMARC/DKIM/CAA, AXFR check on the zone's own nameservers), WHOIS Intelligence (age/expiry signals), IP Intelligence (reverse DNS, ASN/geo/hosting), Email Intelligence (MX/SPF/DMARC, disposable and role signals, Gravatar), SSL Certificate Discovery (SANs, TLS version/cipher, legacy-TLS and CT-log discovery), OSINT Report Generator (tools 53-58 aggregated) and JSON/HTML Export. CLI: `isf --tool dns-enum -t example.com --authorize`. See `docs/advanced-information-gathering.md`.

## What's new in v8.0.0

**NEXT GENERATION SECURITY FRAMEWORK** — 60 tools, menu 01-60 + Exit 61, 1591 automated tests. ISF stays completely free through v8.0.8 under the DARK IBRAHIM Free Use License.

- **Advanced Information Gathering (tools 52-60)** — SpiderFoot Integration, Subdomain Discovery, DNS Enumeration, WHOIS / IP / Email Intelligence, SSL Certificate Discovery, OSINT Report Generator and JSON/HTML Export.
- **Advanced Web Security pack v2.0.2 (tools 42-51)** — SQLi, XSS, CSRF, IDOR/BOLA, SSRF, SSTI, Path Traversal, Smuggling Config, Misconfig and API Security analyzers. Detection only, authorization-gated.
- **Core hardening** — every HTTP path through the SSRF guard with pinned connections, strict target validation, unified finding schema with evidence and confidence, one authorization gate on all active tools.
- **Professional reporting** — CVSS v3.1 + CWE per finding, JSON / HTML / TXT / PDF / SARIF 2.1.0 / evidence bundle from one finding list, with redacted evidence.
- **Framework engine** — scan profiles, scope manager enforced before any network contact, loopback token API mode, and local plugin management with manifest + SHA-256.
- **Quality assurance** — offline `isf --self-check` device verification, DNS-layer scope enforcement, CI on Python 3.9-3.13.

## What's new in v7.9.0

Six new ethical power tools (38 total, Exit is now 39) plus three network tools (41 total, Exit is now 42). All defensive / authorized-testing only — nothing here attacks anyone or fakes a result.

- **Website Vulnerability Scanner** (`vuln-scan`): version-aware technology detection plus a real NVD CVE lookup (8s pause between NVD calls, public rate limit). Score 0-100 + grade A+-F. Matching CVEs are listed with the detected technology and version.
- **Google Dorking Query Builder** (`dorking`): builds Google dork queries (`site:`, `filetype:`, `inurl:`, `intitle:`) and search links for a domain + optional keyword. It never scrapes Google.
- **Image EXIF Analyzer** (`exif-analyze`): reads EXIF/GPS metadata from a local image file with the standard library only (no upload, no Pillow needed) and scores the privacy risk. Warns that GPS data is sensitive.
- **Instagram & Username OSINT** (`username-osint`): checks a username on public profiles (GitHub, GitLab, X, Instagram, Reddit, YouTube, TikTok) with no login and no private data. A platform that blocks the check is reported as blocked, never guessed.
- **SQLi / XSS Checker** (`sqli-xss`, menu 24): professional upgrade — Web Input Discovery and SQL Injection Assessment Engine. Discovers GET query parameters (duplicates preserved), HTML forms (GET + POST, same host only) and JSON inputs; probing is GET / query-parameter only by default, with POST forms and JSON inputs behind the explicit `--probe-post-forms` opt-in (state-changing and hidden-field-heavy forms are always skipped and reported); assesses with DB-error patterns, baseline comparison, boolean differential analysis and measured response-time anomalies (no SLEEP()/BENCHMARK() payload is ever sent). Same-host scope enforcement, explicit authorization, 0.3s rate limiting, max 60 requests per scan, coverage reporting (discovered / assessed / skipped / failed, coverage %), and JSON/HTML/TXT reports with confidence (0-100) and Medium severity at most. Findings are reported as POTENTIAL CANDIDATE with confidence scoring. See `docs/sqli-xss.md` and the report examples in `docs/sqli-xss-examples/`.
- **Password Strength & Hash Audit** (`pass-audit`): fully offline entropy/strength estimate and a dictionary check of your own hash against the built-in common-password list. Your password is never printed in full and nothing leaves the machine.

Tools are numbered 01-60 in menu order, sequentially by category: Network Scanner 01-07, OSINT 08-15, Web Utilities 16-24, Security Utilities 25-32, System Info 33-34, Android Security 35-41, Advanced Web Security 42-51, Advanced Information Gathering 52-60 (Exit is 61).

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
  - **APK Security Analysis** (`apk-analyze`) — ZIP integrity, SHA-256, full plain-XML and binary-AXML manifest parsing (package, version, SDK, permissions, components with exported flags and intent filters), permission risk classification, cryptographic signature verification (v1 JAR + v2/v3/v3.1 APK Signing Block, RSA/RSA-PSS/ECDSA/DSA) with signer certificate fingerprint, subject/issuer and validity, suspicious components.
  - **Android Network Threat Monitor** (`net-monitor`) — analyses supplied connection records/domains for C2 indicators: IOC matches, suspicious ports, direct-IP connections, DGA-like domains.
  - **C2 Indicator Intelligence** (`c2-ioc`) — matches observables (domains, IPs, SHA-256 hashes, URLs, ports) against configurable JSON IOC rules (bundled rule set included; load your own rules with `--ioc-file`).
  - **Android Device Security Audit** (`device-audit`) — audits a supplied device JSON report: root indicators, ADB/developer options, screen lock, encryption, unknown sources, Android version, risky apps.
  - **Android Forensic Log Analysis** (`forensic-log`) — parses logcat/syslog logs, flags suspicious events, builds a timeline and preserves evidence metadata (SHA-256, line count, time range).
  - **Malware Sample Quarantine** (`quarantine`) — safely isolates a sample (copy by default, SHA-256 verified, audit-logged) with list / verify / restore controls. Quarantined files are never executed.
- **No new dependencies** — the Android subsystem uses only the Python standard library.
- **Version 7.9.0 everywhere**; ISF stays completely free through v8.0.8 — no paid tiers, no license activation, no feature restrictions.
- **Tests expanded from 350 to 416** (66 new Android tests + registry updates).

## What's new in v5.0.2

- **SSRF protection** on all six URL-fetching tools (Header Analyzer, URL Scanner, Admin Finder, Technology Detector, CORS Checker, Open Redirect Checker) — centralized `safe_fetch()` with DNS validation, connection pinning to the validated IP, redirect re-validation, hop and body-size limits.
- **DNS Lookup works on Termux / Kali NetHunter rootless** — a shared DNS engine tries the system resolver first, then public resolvers (8.8.8.8, 1.1.1.1) with per-resolver timeouts, limited retry and a TCP 53 fallback; every query reports its resolver, status (SUCCESS / PARTIAL / TIMEOUT / NXDOMAIN / SERVFAIL / REFUSED), response time and retry count, and a timed-out check is reported as not checked. WHOIS server names resolve through the same engine, an IANA bootstrap failure falls back to the known TLD WHOIS server, and WHOIS failures are classified (DNS failure, connect timeout, connection refused, empty response).
- **JWT Decoder** no longer crashes on oversized `exp`/`iat`/`nbf` values; malformed tokens fail cleanly. The decoder presents the header, payload and expiry details in a clean, readable report.
- **Bangladesh operator fix** — the 014 prefix is now correctly identified as Banglalink.
- **Kali install fixed (PEP 668)** — the recommended install now uses a virtual environment; bare `pip install` is refused on modern Kali/Debian.
- **Reliability** — real DNS timeouts, atomic config writes, shared IP-lookup code, plugin import failures are logged instead of swallowed, untrusted terminal output is escaped.
- **Security** — the update checker and every other network call use HTTPS; WHOIS referrals are validated and the raw reply (which can contain registrant PII) is never stored in reports.

## Tools

| No. | Tool | Category | What it does |
|-----|------|----------|--------------|
| 01 | IP Pinger | Network Scanner | Ping a host (ICMP + TCP fallback), input validated against injection |
| 02 | Port Scanner | Network Scanner | Custom ranges, top-100/top-1000, banner grabbing, progress bar |
| 03 | DNS Lookup | Network Scanner | A/AAAA/MX/NS/TXT/CNAME/SOA/CAA/PTR + SPF & DMARC check, resolver fallback with classified statuses |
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
| 17 | Availability + Admin Finder | Web Utilities | DNS/TCP/TLS/HTTP availability diagnosis plus passive-first admin panel discovery, CMS detection and soft-404 filtering |
| 18 | Subdomain Finder | Web Utilities | crt.sh + wordlist (+ custom wordlist), wildcard detection |
| 19 | SSL Certificate Info | Web Utilities | Professional TLS & SSL analyzer: certificate validation, per-protocol handshake testing (SSLv2-TLS 1.3), cipher and chain analysis |
| 20 | Technology Detector | Web Utilities | Evidence-based detection: category, CONFIRMED/POSSIBLE status, confidence, version and exact evidence per technology |
| 21 | CORS Misconfiguration Checker | Web Utilities | Professional CORS analysis: controlled origins, preflight, credentials and Vary checks, evidence-based verdicts |
| 22 | Open Redirect Checker | Web Utilities | Tests common redirect parameters for open redirects |
| 23 | Website Vulnerability Scanner | Web Utilities | Tech detection + real NVD CVE lookup, score 0-100 + grade |
| 24 | SQLi / XSS Checker | Web Utilities | Input discovery (GET/forms/JSON) + SQLi/XSS assessment, coverage + confidence scoring |
| 25 | MD5 Hash Generator | Security Utilities | MD5 hash of any text |
| 26 | SHA-256 Hash Generator | Security Utilities | SHA-256 hash of any text |
| 27 | Password Generator | Security Utilities | Strong random password, 8–64 chars |
| 28 | Base64 Encoder / Decoder | Security Utilities | Encode / decode Base64 |
| 29 | MAC Address Lookup | Security Utilities | Vendor (OUI) lookup for a MAC address |
| 30 | Hash Identifier | Security Utilities | Identify MD5, SHA-1, SHA-256, SHA-512, bcrypt, Argon2... |
| 31 | JWT Decoder | Security Utilities | Decode JWT header/payload and expiry details |
| 32 | Password Strength & Hash Audit | Security Utilities | Offline password strength + hash audit, common-password dictionary check |
| 33 | System Info | System Info | OS, CPU, Python version, host details |
| 34 | Check VPN / Proxy | System Info | VPN/proxy detection via public IP and ISP data |
| 35 | Android RAT Detection | Android Security & Malware Intelligence | RAT/spyware indicator scoring for an APK (static) |
| 36 | APK Security Analysis | Android Security & Malware Intelligence | Manifest, permissions, certificate, ZIP integrity |
| 37 | Android Network Threat Monitor | Android Security & Malware Intelligence | C2 indicators in supplied connections/domains |
| 38 | C2 Indicator Intelligence | Android Security & Malware Intelligence | IOC matching (domains, IPs, hashes, URLs, ports) |
| 39 | Android Device Security Audit | Android Security & Malware Intelligence | Device posture from a supplied JSON report |
| 40 | Android Forensic Log Analysis | Android Security & Malware Intelligence | Suspicious events, timeline, evidence metadata |
| 41 | Malware Sample Quarantine | Android Security & Malware Intelligence | Safe sample isolation (copy, SHA-256 verified) |
| 42 | SQLi Analyzer | Advanced Web Security | Error, boolean and time-based SQL injection analysis (time confirmed twice with control) |
| 43 | XSS Analyzer | Advanced Web Security | Reflected context-aware, stored re-fetch and DOM source-to-sink analysis |
| 44 | CSRF Checker | Advanced Web Security | Missing form tokens, SameSite flags, state change over GET |
| 45 | IDOR/BOLA Checker | Advanced Web Security | Two-account comparison + unauthenticated access test |
| 46 | SSRF Detector | Advanced Web Security | Error-leak/behaviour analysis, optional out-of-band callback |
| 47 | SSTI Detector | Advanced Web Security | Arithmetic canaries + template engine fingerprinting |
| 48 | Path Traversal | Advanced Web Security | Encoded/double-encoded/null-byte variants, harmless markers |
| 49 | Smuggling Config | Advanced Web Security | Proxy chain, CL/TE leniency signals, HTTP/2 downgrade exposure |
| 50 | Misconfig Scanner | Advanced Web Security | Headers, cookies, CORS, methods, banners, exposed files, debug pages |
| 51 | API Security | Advanced Web Security | OpenAPI, auth gaps, data exposure, GraphQL introspection, rate limiting |
| 52 | SpiderFoot Integration | Advanced Information Gathering | Import a SpiderFoot JSON/CSV export, or run an installed SpiderFoot on an authorized target |
| 53 | Subdomain Discovery | Advanced Information Gathering | crt.sh + extended wordlist, A/AAAA/CNAME validation, wildcard detection, takeover candidates |
| 54 | DNS Enumeration | Advanced Information Gathering | A/AAAA/MX/NS/TXT/CNAME/SOA/CAA/SRV/PTR, SPF/DMARC/DKIM, AXFR check on the zone's own NS, classified query statuses |
| 55 | WHOIS Intelligence | Advanced Information Gathering | Registrar, status, nameservers, domain age, expiry countdown, recent-registration signal |
| 56 | IP Intelligence | Advanced Information Gathering | Resolution, reverse DNS, ASN/geo/hosting per address |
| 57 | Email Intelligence | Advanced Information Gathering | MX/SPF/DMARC posture, disposable and role signals, Gravatar existence |
| 58 | SSL Certificate Discovery | Advanced Information Gathering | Certificate, SANs, issuer, expiry, TLS version/cipher, legacy-TLS + CT-log discovery |
| 59 | OSINT Report Generator | Advanced Information Gathering | Tools 53-58 (or a --modules subset) aggregated into one report |
| 60 | JSON / HTML Export | Advanced Information Gathering | Export a saved report JSON to JSON/HTML, escaped and redacted |

**System command:** `61` — Exit Toolkit (quit ISF). This is a menu command, not a security tool.


### Technology Detector (tool 20)

Evidence-based detection of the technologies behind a website you own or are authorized to test. It checks 37 technologies — web servers (Nginx, Apache, LiteSpeed, IIS, Caddy), CDN/WAF (Cloudflare, CloudFront, Fastly, Akamai, BunnyCDN, Sucuri), frontend frameworks (Next.js, React, Vue.js, Angular, Nuxt, Svelte, Astro), backend stacks (Node.js, PHP, Django, Flask, Laravel, Express, ASP.NET), CMS/commerce (WordPress, Drupal, Joomla, Ghost, Shopify), analytics (Google Tag Manager, Google Analytics, Matomo, Plausible, Microsoft Clarity) and common libraries (jQuery, Bootstrap).

Every technology is judged only from evidence in the fetched response — headers, HTML, JavaScript resources, cookies and the final URL — and reported with its category, a `CONFIRMED` / `POSSIBLE` / `NOT DETECTED` / `ERROR` status, a confidence score (0–100, with High/Medium/Low band) and the exact evidence with its source and resource path. A single weak signal (for example a technology name mentioned in page text) stays `POSSIBLE` with "insufficient evidence" recorded; independent signals combine. A version is shown only when reliable metadata carries one (a versioned header, a generator meta tag, a versioned asset filename); an asset `?ver=` value is labelled estimated. Google Tag Manager and Google Analytics are detected independently — one never proves the other. Version disclosure, missing security headers and debug metadata are listed separately as passive configuration observations.

```bash
isf --tool tech-detect -t https://example.com --authorize
isf --tool tech-detect -t https://example.com --authorize --json
```

Example output table:

| Technology | Category | Status | Version | Confidence | Evidence |
|---|---|---|---|---|---|
| Nginx | Web Server | CONFIRMED | 1.24.0 | 85/100 (High) | Server: nginx/1.24.0 [header: Server] |
| WordPress | CMS | CONFIRMED | 6.4.2 | 98/100 (High) | content="WordPress 6.4.2" [HTML: /] |
| Laravel | Backend | POSSIBLE | - | 45/100 (Low) | laravel [HTML: /] |

The JSON report carries the full structured result under `extra` — one entry per checked technology (including `NOT DETECTED` ones), summary counts, unknown header/generator values and the passive observations — and the same data flows into the HTML, TXT, PDF, SARIF and evidence exports:

```json
{
  "extra": {
    "status": "SUCCESS",
    "final_url": "https://example.com/",
    "counts": {"confirmed": 2, "possible": 1, "not_detected": 34, "error": 0, "total_checked": 37},
    "technologies": [
      {
        "technology": "Nginx",
        "category": "Web Server",
        "status": "CONFIRMED",
        "confidence": 85,
        "confidence_band": "High",
        "version": "1.24.0",
        "version_type": "exact",
        "evidence": [
          {"source": "header", "evidence": "Server: nginx/1.24.0",
           "resource": "Server", "signal": "Server header signature",
           "weight": 85, "version": "1.24.0", "version_type": "exact"}
        ],
        "conflicts": []
      }
    ]
  }
}
```

Fetch failures are classified (`DNS_FAILURE`, `TLS_FAILURE`, `TIMEOUT`, `REDIRECT_BLOCKED`, `INVALID_URL`, `BLOCKED`) and reported as an `ERROR` result in which no technology could be checked. The fetch runs through the shared SSRF guard with IP pinning and redirect re-validation, behind the authorization gate.

Tests for this tool (fully offline, mocked network):

```bash
python3 -m pytest tests/test_tech_detect.py -v
```


### CORS Security Analyzer (tool 21)

Professional CORS configuration analysis for a site you own or are authorized to test. The analyzer sends controlled `Origin` values — an unrelated origin, the serialized `null` origin, the target's own origin and, when you supply one, an expected/trusted origin — on plain GET requests, plus one safe `OPTIONS` preflight for the unrelated origin. No credentials, cookies or Authorization headers are ever sent, and every request runs behind the authorization gate through the shared SSRF guard with IP pinning and TLS verification on. Redirects are followed hop by hop with each hop re-validated, and the CORS headers of every hop are recorded.

Each response is parsed in full: `Access-Control-Allow-Origin` (missing, wildcard, exact, reflected, `null`, or multiple/malformed values), `Access-Control-Allow-Credentials` (`true` / `false` / missing / invalid), `Access-Control-Allow-Methods` and `Access-Control-Allow-Headers` (including wildcard and invalid entries), `Access-Control-Max-Age`, `Access-Control-Expose-Headers` and `Vary: Origin`. Reflection is distinguished from a fixed allowlist by comparing how the answer changes across the controlled origins, and the preflight answer is compared with the actual GET response — a preflight on its own never proves a browser can read the actual response. Fetch failures are classified (`DNS_FAILURE`, `TLS_FAILURE`, `TIMEOUT`, `REDIRECT_BLOCKED`, `INVALID_URL`, `BLOCKED`) with one limited retry on a transient timeout or connection failure, and one failed probe never stops the rest.

```bash
isf --tool cors-check -t https://example.com/api --authorize
isf --tool cors-check -t https://example.com/api --authorize --expected-origin https://app.example.com --json
```

Verdicts are evidence-based configuration statements about the responses actually observed:

| Verdict | Meaning |
|---|---|
| `POTENTIAL MISCONFIGURATION` | Malformed/conflicting CORS headers, invalid method/header entries, or a `null` allow-origin without credentials |
| `REFLECTED ORIGIN DETECTED` | The controlled unrelated origin was reflected in `Access-Control-Allow-Origin` without credentials |
| `WILDCARD ORIGIN DETECTED` | `Access-Control-Allow-Origin: *` without credentials — any site may read the response without credentials; a wildcard alone is a configuration observation |
| `CREDENTIALS CONFIGURATION RISK` | Credentials are allowed together with a reflected, `null` or wildcard origin |
| `NO CORS PERMISSION OBSERVED` | No `Access-Control-Allow-Origin` permission was returned for the controlled origins on the responses checked |
| `CONFIGURATION APPEARS RESTRICTIVE` | A fixed allowlist origin answered, or only the expected/same origin is allowed |
| `INCONCLUSIVE` | Error/blocking responses (for example HTTP 403 or 5xx without CORS headers) masked the application configuration |
| `ERROR` | No probe could be completed (DNS, TLS, timeout, invalid URL or a blocked fetch) |

Example output (Field | Value table, one block per probe):

| Field | Value |
|---|---|
| Target | https://example.com/api |
| Overall Verdict | CREDENTIALS CONFIGURATION RISK |
| Overall Confidence | 90/100 |
| [GET unrelated] Test Origin | https://evil.example.com |
| [GET unrelated] Method | GET |
| [GET unrelated] Status | HTTP 200 |
| [GET unrelated] Allow-Origin | https://evil.example.com |
| [GET unrelated] Allow-Credentials | true |
| [GET unrelated] Vary | Origin |
| [GET unrelated] Verdict | CREDENTIALS CONFIGURATION RISK |
| [GET unrelated] Evidence | GET with Origin https://evil.example.com -> HTTP 200; Access-Control-Allow-Origin: https://evil.example.com; Access-Control-Allow-Credentials: true; ... |

The JSON report carries the full per-probe structure under `extra` — parsed headers, verdict, confidence, evidence, reason, observations, redirect hops and error classification for every probe — and the same data flows into the HTML, TXT, PDF, SARIF and evidence exports. Findings are configuration or potential-candidate observations with exact evidence.

Tests for this tool (fully offline, mocked network):

```bash
python3 -m pytest tests/test_cors_analyzer.py -v
```

### TLS & SSL Security Analyzer (tool 19)

Professional TLS analysis for a host you own or are authorized to test. The target may be a domain, a URL or `host:port` (IPv4 and IPv6 included); `--port` overrides any port in the target text. Every handshake runs behind the authorization gate, resolves and validates the host exactly once, and pins each connection to a validated address with the original hostname kept for SNI. Tool 58 (`ssl-discovery`) shares this same TLS engine.

The primary handshake verifies the certificate chain against the system trust store. Protocol probes, the weak-cipher offer, the no-SNI comparison and any certificate-inspection retry after a verification failure use unverified handshakes only to observe negotiation and read the presented certificate; they are labelled as inspection and never change the trust verdict.

Each protocol from SSLv2 to TLS 1.3 gets one real handshake pinned to exactly that protocol. A protocol is `SUPPORTED` only when that handshake negotiated it, `REJECTED` only when the server's alert refused it, `INCONCLUSIVE` for timeouts, resets and ambiguous failures, and `NOT TESTABLE` when the local OpenSSL build cannot offer the protocol at all — a local inability is never reported as a server rejection or as the protocol being disabled. Legacy protocols (SSLv2, SSLv3, TLS 1.0, TLS 1.1) that complete a handshake are flagged, as are weak cipher suites (RC4, DES, 3DES, NULL, EXPORT, MD5/SHA1 MAC, anonymous or RSA key exchange without forward secrecy) — including a dedicated TLS 1.2 handshake offering only weak suites, so a weak suite the server accepts is found even when the primary handshake negotiated a strong one. Cipher analysis is reported per protocol version: key exchange, authentication, encryption and mode (AES-GCM/CBC, ChaCha20-Poly1305), hash with its role (MAC, PRF or HKDF), key size when the suite name or handshake states it, and forward secrecy. The certificate signature algorithm, the handshake signature algorithm and the cipher-suite hash are reported as three separate fields.

Certificate validation covers subject, issuer, serial, validity and days remaining (warnings at 30/15/7 days and expired), SANs with exact vs wildcard hostname matching (a wildcard never covers the apex), signature algorithm, public-key algorithm and size, self-signed detection and trust. The chain section lists leaf/intermediate/root certificates where the TLS API enumerates them, issuer relationships, completeness, expired intermediates and missing-intermediate suspicion; a server-supplied chain is never treated as trusted — trust comes only from verification against the system trust store. Extras report ALPN, compression, secure renegotiation, session resumption, OCSP stapling, Certificate Transparency (embedded SCT) and SNI behavior; anything the local TLS API cannot observe is `NOT TESTED`, and a missing optional feature is an observation, never a vulnerability finding.

```bash
isf --tool ssl-info -t example.com --authorize
isf --tool ssl-info -t https://example.com:8443 --authorize --json
isf --tool ssl-info -t example.com --port 8443 --authorize
```

Certificate validity and protocol security are judged independently — a valid certificate does not make a legacy configuration secure, and TLS 1.3 support does not prove legacy protocols are disabled:

| Verdict | Meaning |
|---|---|
| `SECURE CONFIGURATION OBSERVED` | Valid, trusted, hostname-matching certificate; TLS 1.2/1.3 supported; TLS 1.0/1.1 tested and rejected; no weak cipher observed (SSLv2/SSLv3 may be `NOT TESTABLE` locally and are listed as such) |
| `LEGACY TLS ENABLED` | A legacy protocol (SSLv2/SSLv3/TLS 1.0/TLS 1.1) completed a real handshake |
| `WEAK CIPHER DETECTED` | A weak cipher suite was negotiated or accepted from the weak-only offer |
| `CERTIFICATE EXPIRED` | The certificate validity period has ended |
| `CERTIFICATE EXPIRING` | The certificate expires within 30 days |
| `CERTIFICATE VALID` | Dates, hostname and trust chain all pass |
| `HOSTNAME MISMATCH` | No SAN in the certificate matches the target hostname |
| `TRUST VERIFICATION FAILED` | The chain did not verify against the system trust store |
| `INCONCLUSIVE` | A check could not be completed or a protocol result was ambiguous; nothing untested is reported as disabled |
| `ERROR` | DNS, connection or TLS failure prevented the analysis |

Example output (sections; the protocol table is Protocol \| Status \| Cipher \| Assessment):

| Field | Value |
|---|---|
| [Certificate Validation] | |
| Subject | example.com |
| Issuer | Example CA |
| Validity | Valid for 74 more day(s). |
| Signature algorithm | sha256WithRSAEncryption |
| Public key | RSA 2048 bits |
| Hostname check | PASS - matches SAN example.com (exact match) |
| Trust chain | PASS - verified against the system trust store |
| Certificate verdict | CERTIFICATE VALID |
| Protocol verdict | SECURE CONFIGURATION OBSERVED |
| [TLS Protocol Analysis] | |
| TLS 1.0 | REJECTED \| - \| legacy protocol rejected by the server |
| TLS 1.2 | SUPPORTED \| ECDHE-RSA-AES128-GCM-SHA256 \| modern protocol supported |
| TLS 1.3 | SUPPORTED \| TLS_AES_256_GCM_SHA384 \| modern protocol supported |
| [Cipher Analysis] | |
| TLS 1.3 cipher | TLS_AES_256_GCM_SHA384 - STRONG; key exchange ephemeral Diffie-Hellman (TLS 1.3); encryption AES-256 GCM; hash SHA384 (HKDF); forward secrecy True; flags: none |
| [Certificate Chain] | |
| Chain status | VERIFIED |
| [Security Findings] | |
| Findings | none observed in the checks performed |

The JSON report carries the full structured result under `extra` — target, DNS addresses (IPv4/IPv6), local OpenSSL capabilities, certificate record, chain record, one entry per protocol (attempted, status, negotiated version, cipher, failure reason, evidence, assessment), per-version cipher analyses, the weak-cipher probe, extras and all verdicts — and the same data flows into the HTML, TXT, PDF, SARIF and evidence exports.

OpenSSL compatibility: what can be tested depends on the local OpenSSL build. Modern builds (OpenSSL 3.x) no longer offer SSLv2/SSLv3, so those protocols report `NOT TESTABLE` with the local OpenSSL version named; TLS 1.0/1.1 probing lowers the security level for that probe handshake only so legacy negotiation is tested for real. Chain enumeration uses the TLS API where it exposes the presented chain; where it does not, intermediate detail is `NOT TESTED` and completeness is judged from the verification outcome.

Tests for this tool (real loopback TLS fixtures with in-test generated certificates, plus mocked classification cases):

```bash
python3 -m pytest tests/test_tls_analyzer.py -v
```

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

### Kali NetHunter rootless (Android, ARM64)

NetHunter is a Kali environment, so it uses `apt` — there is no
`pkg` command in NetHunter.

```bash
apt update
```

```bash
apt install -y python3 python3-venv git
```

Then clone and install ISF in a virtual environment, exactly as
in the recommended install above:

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

### Termux (Android, ARM64)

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

### Arch Linux

```bash
sudo pacman -S python python-pip git
```

Then clone and install ISF in a virtual environment, exactly as
in the recommended install above:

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

### Any other terminal

ISF runs in any terminal with Python 3.9 or newer — Kali Linux,
Arch Linux, Debian, Ubuntu, Fedora, Termux, Kali NetHunter and
other Linux terminals on ARM64 and x86_64. Use the virtual
environment install above.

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
| Arch Linux (x86_64) | Supported — see the Arch Linux section |
| Termux on Android (ARM64/aarch64) | Supported — see the Termux section |
| Kali NetHunter rootless (Android) | Supported — apt install above; DNS Lookup uses the public-resolver fallback |
| Linux x86_64 (other distros) | Supported — same install |
| Windows | Supported — see the Windows section |


### Optional dependencies

`PyYAML` and `phonenumbers` are optional extras — a core `pip install .` never fails because they are unavailable. If they are missing, ISF still runs: the config file is read with the built-in parser, and Phone Info uses built-in country and operator detection for Bangladeshi numbers. For the full experience, install the extras inside your virtual environment:

```bash
pip install ".[full]"
```

## Usage

### Interactive menu

```bash
python3 main.py
```

Pick a tool number (01–60, 61 to exit), enter the target when asked, and press Enter to return to the menu. After a scan you are asked `Save report? (j/h/t/p/s/e/n)` — `j` = JSON, `h` = HTML, `t` = TXT, `p` = PDF, `s` = SARIF, `e` = evidence bundle, `n` = no. Reports are saved in `~/.isf/reports/`.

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
isf --tool adv-sqli -t "https://example.com/search?q=1" --authorize
isf --tool subdomain-discovery -t example.com --authorize
isf --tool dns-enum -t example.com --authorize
isf --tool osint-report -t example.com --modules dns,whois,ssl --authorize
isf --tool spiderfoot --file export.json
isf --tool osint-export --file report.json --mode both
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
ISF-v8.0.0/
├── main.py                 # Shim: `python3 main.py` still works
├── web_security_self_test.py # Advanced Web Security pack lab self-test
├── docs/                   # Guides (advanced web, Android, engine, QA, ...)
├── pyproject.toml          # pip install . -> global `isf` command
├── requirements.txt
├── requirements-dev.txt    # pytest + coverage (development only)
├── logo.jpg
├── isf/
│   ├── __init__.py         # VERSION = "8.0.0"
│   ├── __main__.py
│   ├── main.py             # Menu + CLI entry point
│   ├── core/
│   │   ├── config.py       # ~/.isf/config.yaml
│   │   ├── utils.py        # Shared session, get_public_ip, validators
│   │   ├── report.py       # JSON / HTML / TXT report export
│   │   └── logger.py       # isf.log + history.log
│   ├── android/          # Android Security & Malware Intelligence engines
│   │   ├── rat_detect.py   # RAT / spyware indicator engine
│   │   ├── axml.py         # Full binary AndroidManifest (AXML) parser
│   │   ├── apk_analyze.py  # APK manifest, permissions, certificate
│   │   ├── net_monitor.py  # Connection / DNS threat analysis
│   │   ├── c2_ioc.py       # IOC matching engine + default rules
│   │   ├── device_audit.py # Device posture audit
│   │   ├── forensic_log.py # Log analysis + evidence metadata
│   │   ├── quarantine.py   # Safe sample isolation
│   │   └── data/default_iocs.json
│   ├── plugins/
│   │   ├── __init__.py     # Registry + auto-discovery
│   │   ├── network.py      # Ping, port scan, DNS, header analyzer
│   │   ├── osint.py        # IP tracker, my IP, phone, username
│   │   ├── web.py          # URL scan, admin finder, subdomains, SSL
│   │   ├── security.py     # Hashes, password, Base64, MAC, hash-id, JWT
│   │   ├── system.py       # System info, VPN check
│   │   ├── new_tools.py    # WHOIS, tech detector, CORS, open redirect
│   │   ├── ethical_tools.py # Vuln scanner, dorking, EXIF, SQLi/XSS, pass audit
│   │   ├── sqli_engine.py  # SQLi/XSS assessment engine (menu 24)
│   │   ├── advanced_web.py # Phase 2 API/IDOR/SSTI/CSRF/XSS engine
│   │   ├── android.py      # 7 Android tools (menu numbers 35-41)
│   │   ├── web_security_tools.py # Advanced Web Security tools 42-51
│   │   └── info_gathering.py # Advanced Information Gathering tools 52-60
│   └── web_security/       # Advanced Web Security pack engine + lab
├── tests/                  # pytest test suite (1591 tests)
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

Inside your virtual environment (PEP 668 — see Installation):

```bash
pip install -r requirements.txt -r requirements-dev.txt
```

```bash
python3 -m pytest tests/ -v
```

1591 automated tests — the suite runs fully offline, no network access needed.

## License and disclaimer

Copyright (c) 2024-2026 **DARK IBRAHIM** — original author of ISF.

ISF is **free to use** under the
[DARK IBRAHIM Free Use License v1.0](LICENSE) (see also
[NOTICE.md](NOTICE.md)):

- Use ISF free for personal, educational, research, and authorized
  security-testing purposes.
- Share exact copies free, with the LICENSE and NOTICE included.
- Modified versions must credit DARK IBRAHIM as the original author,
  describe their changes, stay free, and keep this license.
- **Do not sell ISF, do not rebrand it as your own work, and do not
  remove the DARK IBRAHIM name, copyright, or branding.**

For educational purposes and authorized security testing only. Only test systems you own or are authorized to test. DARK IBRAHIM is not responsible for any misuse.

<div align="center">

Made by **DARK IBRAHIM** — Cyber Security Expert & Bug Hunter — [GitHub](https://github.com/darkibrahim193-tech) — [Telegram](https://t.me/Hunter_1B4H14) — [Website](https://darkibrahim193-tech.github.io/)

</div>
