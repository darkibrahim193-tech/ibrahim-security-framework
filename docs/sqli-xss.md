# SQLi / XSS Checker — Option 24 (`sqli-xss`)

Menu **24** · Web Utilities · `isf --tool sqli-xss -t <URL> --authorize`

> **Authorized testing only.** Use this tool only on systems you own
> or are authorized to test. In the menu ISF asks for confirmation
> before any request; in CLI mode `--authorize` is required.
> DARK IBRAHIM is not responsible for any misuse.

## What it does

A modular Web Input Discovery and SQL Injection Assessment Engine
(`isf/plugins/sqli_engine.py`). The public entry points in
`isf/plugins/ethical_tools.py` (`probe_sqli_xss`, `run_sqli_xss`,
`detect_sqli_errors`, `reflection_found`) are thin wrappers, so
existing imports keep working.

### 1. Input discovery

| Source | How it is found |
|---|---|
| GET query parameters | Parsed from the URL; duplicate names are preserved and each name is tested once with all occurrences replaced by the probe value. |
| HTML forms | Parsed with the standard-library `html.parser` (no new dependency). GET and POST forms on the same host. Probing is GET / query-parameter only by default: POST forms are submitted only with the explicit `--probe-post-forms` opt-in (menu prompt, default no), and state-changing forms (login, password, transfer/payment, delete/remove, logout, register, checkout) plus hidden-field-heavy forms are always skipped and reported with the reason. Hidden fields are never probed directly. |
| JSON inputs | Top-level keys of a JSON response (depth ≤ 2). Probing sends a POST, so JSON inputs follow the same `--probe-post-forms` opt-in as POST forms. |
| No inputs at all | One synthetic default parameter `q` is tested and **labelled as invented** — never presented as a real parameter. |

Every discovered input carries its source (`url-query`, `form-get`,
`form-post`, `json`, `default`), method, action URL and value.
Out-of-scope form actions (another host), file/submit/button
inputs, multipart forms and unsupported methods are skipped with a
recorded reason — never probed silently.

### 2. SQLi / XSS assessment (non-destructive only)

- **DB error patterns** — 12 patterns (MySQL, MSSQL, Oracle,
  SQLite, PostgreSQL, OLE DB, JDBC). An error already present in
  the baseline response is subtracted, so a site that always shows
  an error cannot produce a false finding.
- **Baseline comparison** — status, body length and body content
  of every probe are compared with the baseline response.
- **Boolean differential** — a true/false condition pair
  (`' AND '1'='1` vs `' AND '1'='2`). A finding needs the true
  condition to behave like the baseline *and* the false condition
  to behave differently. Both behaving like the baseline is a
  clean result, not a finding.
- **Response-time anomaly** — timing is only *measured*. No
  SLEEP(), BENCHMARK() or other delay-inducing payload is ever
  sent. A probe much slower than the baseline (3× and at least
  2 s slower) is recorded as **inconclusive**, never as a finding.
- **XSS** — the unique token `isfxss7d3` inside a `<script>` tag.
  A finding needs the marker reflected **unescaped in an
  executable script context**: the exact payload
  (`isfxss7d3<script>alert(1)</script>`), or the token immediately
  followed by that same unescaped script element, and the payload
  must not already be present on the baseline page. An escaped
  reflection (`&lt;script&gt;`) next to the page's own `<script>`
  tag, or a token echoed as plain text, is not a finding. The
  reflection context (`html` / `tag_attribute` / `script`) is
  recorded in the finding.

Confidence: DB error **70**, reflected token **65**, boolean
differential **55** (0–100). Severity is **Medium at most** —
never Critical or High.

### 3. Verdicts

| Verdict | Meaning |
|---|---|
| `no_candidates` | Clean completed scan. |
| `potential_candidate` | At least one POTENTIAL CANDIDATE finding; manual verification required. |
| `inconclusive` | Responses were received but the assessment could not decide (empty body, ambiguous boolean result, timing anomaly). |
| `scan_incomplete` | Baseline unreachable or HTTP 4xx/5xx, a probe fetch failed, a probe was blocked (HTTP 403/404/500 or redirect), or the request limit was hit — even when candidates were also found. |

**This scanner can never report a "verified vulnerability".**
It never exploits, extracts, modifies or deletes data and never
bypasses authentication. Every finding is a POTENTIAL CANDIDATE.

### 4. Scope and safety

- Authorization is required before any request
  (`ToolContext.require_authorization()`). Authorization covers
  the target, not every form on it: POST form probing is a
  separate explicit opt-in (`--probe-post-forms`), and
  state-changing / hidden-field-heavy forms are skipped and
  reported even with the opt-in. Skipped forms appear in the
  report (`skipped_forms` with endpoint, fields and reason), and
  a scan where no discovered input was probed is
  `scan_incomplete`, never clean.
- Every form action and every redirect hop must stay on the target
  host. An out-of-scope redirect stops the scan; out-of-scope
  forms are skipped and reported.
- SSRF protection applies to every GET (`safe_fetch`) and POST
  (`safe_post`): DNS validation plus connection pinning to the
  validated IP address on every request. `--allow-private` is needed for local
  lab targets (127.0.0.1 / private IPs) and must only be used for
  your own local services.
- Rate limiting: 0.3 s minimum between requests (menu/CLI mode).
- Request limit: 60 requests per scan by default.
- Parameter limit: 4 parameters per scan by default.
- Fail-fast transport: no retries on HTTP 429 / 5xx.
- Probes sent per parameter: 2 SQLi error probes, 2 boolean
  probes (the false probe is only sent when the true probe
  succeeds), 1 XSS probe — 5 at most, fewer when an error
  finding ends the SQLi probes early.

### 5. Coverage

Every report shows: discovered / assessed / skipped / failed
counts, verified count and total, coverage % (**verified ÷ all
known inputs** — verified means an input with at least one
completed HTTP 2xx probe and no failed check; all known inputs
means discovered inputs plus inputs skipped at discovery, e.g.
submit/file inputs — over-cap skips are already in the
discovered count, so they are not counted twice), the reason for
every skipped input and every failed check (timeout / blocked /
connection / dns / http_403 / http_404 / http_500 / redirect /
request_limit), and the coverage notes. A probe that returns HTTP
403/404/500 or a redirect is a **failed** probe, not a completed
one. `coverage_complete` is True only when nothing was skipped
or failed — coverage is never reported as complete while inputs
remain untested, and the percentage is never 100% when inputs
were skipped or checks failed.

### 6. Reports

JSON, HTML and TXT (menu: save prompt `j/h/t`; CLI:
`--json` / `--html` / `--txt`). Every report carries the full
assessment in `extra["assessment"]` (target, authorization
status, timestamp, discovered/tested inputs, detection method,
evidence, confidence, severity, coverage, errors, skipped
checks, coverage notes). Examples generated against a local lab
server only: `docs/sqli-xss-examples/`.

## CLI

```
isf --tool sqli-xss -t 'https://example.com/search?q=1' --authorize
isf --tool sqli-xss -t 'https://example.com/search?q=1' --authorize --mode sqli
isf --tool sqli-xss -t 'https://example.com/search' --authorize --probe-post-forms
isf --tool sqli-xss -t 'https://example.com/search?q=1' --authorize --max-params 6 --max-requests 40 --json
isf --tool sqli-xss -t 'http://127.0.0.1:8000/search?q=1' --authorize --allow-private
```

`--mode` is `sqli`, `xss` or `both` (in the menu: 1 / 2 / 3;
the digits 1 / 2 / 3 also work in CLI mode).
`--max-params` is 1–20 (default 4). `--max-requests` defaults to 60.
`--probe-post-forms` opts in to probing discovered POST forms and
JSON inputs (search/filter shapes; state-changing and
hidden-field-heavy forms are always skipped and reported). Without
it, probing is GET / query-parameter only. Coverage is tracked per
endpoint + parameter, so the same parameter name on two endpoints
counts as two inputs.

## P0 fixes (2026-12-04 audit, before upload)

- **B1** — XSS false positive fixed: token + `<script>` must be in the same reflection.
- **B2** — Blocked probes (HTTP 403/404/500, redirect) are failed probes; a blocked scan is `scan_incomplete` at 0% verified coverage.
- **B3** — Coverage % is verified coverage (see §5), not assessed ÷ discovered.
- **B7** — Timeouts wrapped in a `ConnectionError` are classified `timeout`.
- **B4** — CLI `--mode 1` / `2` / `3` map to `sqli` / `xss` / `both`.
- **B8** — Findings are visible as label/value rows in TXT/HTML/terminal reports, and the report renderers use the union of all row keys.

## Install and verify — Kali NetHunter Rootless

These steps run in the Kali NetHunter rootless terminal on the phone.
Each command is separate — run them one at a time.

```
git clone https://github.com/darkibrahim193-tech/ibrahim-security-framework.git
```

```
cd ibrahim-security-framework
```

```
python3 -m venv .venv
```

```
source .venv/bin/activate
```

```
pip install -r requirements.txt
```

```
python3 main.py
```

In the menu, choose **24** (SQLi / XSS Checker), enter the URL of
a site **you own or are authorized to test**, answer `y` to the
authorization question, and choose the test mode (3 = both).

Verify the upgrade worked:

```
python3 -m pytest tests/test_sqli_xss_engine.py tests/test_sqli_xss_auth.py tests/test_plugins_ethical.py -q
```

All tests in those files must pass. For a safe local check, run
the lab tests only (they start their own server on 127.0.0.1
and test nothing on the internet):

```
python3 -m pytest tests/test_sqli_xss_engine.py -q -k lab
```

To test your own local lab site, add `--allow-private` — only
for your own local services, never for someone else's server.
