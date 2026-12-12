# Advanced Information Gathering — tools 52–60

Nine information-gathering tools in their own **Advanced
Information Gathering** menu category. ISF now has **60 tools**,
menu 01–60, Exit 61. Tools 01–51 keep their numbers. The Advanced
Web Security pack is v2.0.2; the ISF version is 8.0.0.

| No. | Tool | Slug | What it does |
|-----|------|------|--------------|
| 52 | SpiderFoot Integration | `spiderfoot` | Import a SpiderFoot JSON/CSV export, or run an installed SpiderFoot against an authorized target |
| 53 | Subdomain Discovery | `subdomain-discovery` | crt.sh + extended wordlist, A/AAAA/CNAME validation, wildcard detection, takeover candidate signals |
| 54 | DNS Enumeration | `dns-enum` | A/AAAA/MX/NS/TXT/SOA/CAA/SRV, SPF/DMARC/DKIM analysis, AXFR check on the zone's own nameservers |
| 55 | WHOIS Intelligence | `whois-intel` | Registrar, status, nameservers, domain age, expiry countdown, recently-registered signal |
| 56 | IP Intelligence | `ip-intel` | Host resolution, reverse DNS, ASN/geo/hosting per address |
| 57 | Email Intelligence | `email-intel` | MX, SPF, DMARC, disposable and role-account signals, Gravatar existence |
| 58 | SSL Certificate Discovery | `ssl-discovery` | Certificate, SANs, issuer, expiry, TLS version/cipher, legacy-TLS and CT-log discovery |
| 59 | OSINT Report Generator | `osint-report` | Tools 53–58 (or a `--modules` subset) aggregated into one unified report |
| 60 | JSON / HTML Export | `osint-export` | Export a saved ISF report JSON to JSON/HTML with escaping and redaction |

## Use

Menu: pick 52–60 and follow the prompt. Network tools ask for
authorization confirmation first; in CLI mode they need
`--authorize`. SpiderFoot import and JSON/HTML export are local
file tools; SpiderFoot run mode is authorization-gated inside the
tool.

CLI examples (each command on its own):

```bash
isf --tool subdomain-discovery -t example.com --authorize
```

```bash
isf --tool dns-enum -t example.com --authorize
```

```bash
isf --tool whois-intel -t example.com --authorize
```

```bash
isf --tool ip-intel -t example.com --authorize
```

```bash
isf --tool email-intel -t admin@example.com --authorize
```

```bash
isf --tool ssl-discovery -t example.com --authorize
```

```bash
isf --tool ssl-discovery -t example.com --port 8443 --authorize
```

```bash
isf --tool osint-report -t example.com --authorize
```

```bash
isf --tool osint-report -t example.com --modules dns,whois,ssl --authorize
```

```bash
isf --tool spiderfoot --file export.json
```

```bash
isf --tool spiderfoot -t example.com --mode run --authorize
```

```bash
isf --tool osint-export --file report.json --mode both
```

```bash
isf --tool osint-export --mode html --output report.html
```

## Notes per tool

- **SpiderFoot Integration** detects `spiderfoot`, `sf.py` or
  `spiderfoot-cli` on PATH. Import mode parses a SpiderFoot
  JSON/CSV export (records are redacted and capped). Run mode
  executes the installed SpiderFoot with list arguments (no
  shell), a timeout cap and an output cap, then parses its JSON
  output. When SpiderFoot is not installed, import still works
  and the output shows install guidance (`pipx install
  spiderfoot` or `sudo apt install spiderfoot` on Kali/Debian).
- **Subdomain Discovery** combines crt.sh certificate
  transparency names with an extended built-in wordlist (or
  `--wordlist`), validates A/AAAA/CNAME, excludes wildcard-DNS
  answers, keeps source attribution per host, and flags
  takeover candidates: a CNAME to a hosted-service pattern where
  neither the name nor the CNAME target resolves. A candidate is
  reported for the owner to verify.
- **DNS Enumeration** reads the full record set, parses SPF,
  DMARC, DKIM (common selectors) and CAA, checks common SRV
  service names, and attempts one zone transfer (AXFR) against
  each of the zone's own nameservers (max 3), reporting allowed
  or refused. Detection only.
- **WHOIS Intelligence** follows the IANA referral, parses
  registrar, dates, domain status, nameservers and DNSSEC, and
  reports domain age, expiry countdown and a
  recently-registered signal. The raw WHOIS reply is never
  stored in reports.
- **IP Intelligence** resolves a host to its addresses, adds
  reverse DNS and ASN/geo/hosting data from the shared IP
  providers. A non-public address is classified and reported as
  such; it is never geolocated as a public address.
- **Email Intelligence** accepts an email address or a domain:
  format validation, role-account and disposable-domain
  signals, MX/SPF/DMARC posture, and a Gravatar existence check
  by MD5 hash. No breach data and no people enumeration.
- **SSL Certificate Discovery** connects to a validated address
  (pinned, original hostname kept for SNI and certificate
  checks), reports subject, issuer, serial, SANs, expiry, TLS
  version and cipher, checks whether legacy TLS (1.1 and below)
  is accepted, and lists CT-log names from crt.sh. It shares the
  TLS engine with tool 19 (`ssl-info`, the full TLS & SSL
  Security Analyzer) and accepts a domain, URL or `host:port`;
  `--port` selects a non-443 TLS port and `--allow-private` is
  for your own local services only.
- **OSINT Report Generator** runs tools 53–58, or the subset
  named by `--modules subdomain,dns,whois,ip,email,ssl`, against
  one target and aggregates rows, findings and per-module detail
  into one result. One module failing never stops the others;
  its status is reported in the table.
- **JSON / HTML Export** reads a saved ISF report JSON
  (`--file`, or the newest saved report when no file is given)
  and writes JSON and/or HTML (`--mode json|html|both`, default
  both) to `--output` (a file for one format, a folder
  otherwise; default the report folder). Rendering reuses the
  core report engine, so values are escaped and secrets are
  redacted; files are written symlink-safely with mode 0600.

## Safety

Authorized testing only. Fixed-host lookups (crt.sh, Gravatar,
IP providers) go through the core SSRF-guarded fetch with
connection pinning; DNS names are scope-checked before the
resolver is touched; request counts and timeouts are capped.
Findings flow into the normal ISF report export
(JSON/HTML/TXT/PDF/SARIF/evidence).
