# Advanced Web Security pack v2.0.2 — tools 42–51

Ten professional analyzers in their own **Advanced Web Security**
menu category. ISF now has **60 tools**, menu 01–60,
Exit 61. Tools 01–41 keep their numbers; tools 52–60 are the
Advanced Information Gathering category (see
`docs/advanced-information-gathering.md`).

| No. | Tool | Slug | Checks |
|-----|------|------|--------|
| 42 | SQLi Analyzer | `adv-sqli` | Error, boolean and time-based SQL injection analysis; time-based confirmed twice with a control request |
| 43 | XSS Analyzer | `adv-xss` | Reflected context-aware, stored re-fetch, DOM source-to-sink review |
| 44 | CSRF Checker | `adv-csrf` | Missing form tokens, SameSite cookie flags, state change over GET |
| 45 | IDOR/BOLA Checker | `adv-idor` | Two-account comparison, unauthenticated access test |
| 46 | SSRF Detector | `adv-ssrf` | Error-leak/behaviour analysis, optional out-of-band callback |
| 47 | SSTI Detector | `adv-ssti` | Arithmetic canaries, template engine fingerprinting |
| 48 | Path Traversal | `adv-traversal` | Encoded, double-encoded and null-byte variants, harmless markers |
| 49 | Smuggling Config | `adv-smuggling` | Proxy chain, CL/TE leniency signals, HTTP/2 downgrade exposure (non-attacking probes only) |
| 50 | Misconfig Scanner | `adv-misconfig` | Headers, cookies, CORS, methods, banners, exposed files, debug pages |
| 51 | API Security | `adv-api` | OpenAPI discovery, auth gaps, data exposure, GraphQL introspection, rate limiting, verbose errors |

## Use

Menu: pick 42–51, enter the target URL, confirm authorization.
CLI examples (each command on its own):

```bash
isf --tool adv-sqli -t "https://example.com/search?q=1" --authorize
```

```bash
isf --tool adv-idor -t https://example.com --cookie "session=ACCOUNT_A" --second-cookie "session=ACCOUNT_B" --authorize
```

```bash
isf --tool adv-xss -t https://example.com --stored-submit-url https://example.com/comment --stored-view-url https://example.com/comments --authorize
```

```bash
isf --tool adv-ssrf -t https://example.com --oob-callback https://your-callback.example/isf-canary --authorize
```

Extra flags: `--max-pages`, `--delay`, `--insecure`. Cookies can
also come from `ISF_COOKIE` / `ISF_SECOND_COOKIE`. Cookies and
tokens are redacted from every report. Findings flow into the
normal ISF report export (JSON/HTML/TXT/PDF/SARIF/evidence).

## Engine

- `isf/web_security/` — core HTTP client, crawler, report, runner,
  CLI and interactive menu (`web_security_menu()`), plus one file
  per analyzer in `isf/web_security/modules/`.
- Python standard library only for the pack; no new dependencies.
- Detection only, authorized testing only: explicit permission is
  required before the first request, a crashing analyzer never
  stops the scan, and findings carry severity, confidence
  (confirmed/likely/possible), evidence and remediation.

## Local lab & self-test

```bash
python3 web_security_self_test.py
```

Starts the intentionally vulnerable lab on `127.0.0.1` only, runs
all 10 analyzers, checks the safe endpoints stay clean and verifies
the permission refusal sends zero requests.
