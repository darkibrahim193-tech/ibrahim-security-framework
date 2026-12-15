# ISF Option 17 — Website Availability + Admin Panel Discovery

Option 17 keeps its original menu number and `admin-finder` CLI slug.
In the menu and CLI it now runs two integrated stages by default:

1. **Website Availability & Connectivity Analyzer**
2. **Passive-first Admin Panel Discovery**

Explicit authorization is required before any active check. The tool
only makes low-impact HTTP GET requests. It never submits login forms,
tries passwords, bypasses authentication, evades a WAF, or stores
passwords, cookies, tokens, or private page content.

## Availability diagnosis

The diagnostic order is:

1. Validate and normalize the URL.
2. Resolve A/AAAA addresses and record IPv4/IPv6 results.
3. Test TCP connectivity to one validated address per family.
4. For HTTPS, perform a verified TLS handshake and read certificate
   expiry, TLS version, and cipher.
5. Perform an HTTP GET through ISF's SSRF-safe fetch layer.
6. Track redirects hop by hop with loop and hop limits.
7. Record status, reason, response time, final URL, safe response
   headers, Content-Type, body byte count, and page title.
8. When the target uses a default port, also check the alternate
   HTTP/HTTPS scheme.
9. Produce a final verdict that distinguishes DNS, TCP, TLS, proxy,
   redirect, HTTP 403/404/429, and HTTP 5xx conditions.

A successful TCP connection alone is never reported as website
availability. HTTP 403 and 404 mean the server responded; they are not
reported as network downtime. TLS verification is always enabled.

## Admin panel discovery

Discovery is passive-first:

- Homepage HTML links and form actions
- Public `robots.txt` rules and sitemap references
- Public `sitemap.xml` and a bounded number of child sitemaps
- Same-origin JavaScript files referenced by the homepage
- CMS identification: WordPress, Joomla, Drupal, Magento, Laravel,
  Django, cPanel, and Plesk
- CMS-specific paths when a platform is identified
- The original conservative 20-path standard profile
- An explicit `deep` profile with additional common paths
- Optional user-supplied relative paths

Active checks use bounded concurrency, a configurable delay, a total
request budget, multi-baseline soft-404 comparison, catch-all and WAF
detection, and redirect-chain tracking. Remaining checks stop after an
HTTP 429 rate-limit response or confirmed HTTP 403 blocking.

Professional classifications are:

- Confirmed Login Interface
- Potential Admin Interface
- Redirected Login Interface
- Authentication Protected
- Forbidden / Access Restricted
- Not Found
- Inconclusive

HTTP 200 alone is never proof of an admin panel. A discovered login
interface is not claimed to be vulnerable.

## Menu use

Choose `17`, enter the target, choose a mode, and confirm
authorization:

```text
1 = Website Availability + Admin Panel Discovery (default)
2 = Website Availability only
3 = Admin Panel Discovery only
```

## CLI examples

Combined mode with JSON, TXT, and HTML reports:

```bash
isf --tool admin-finder -t https://example.com --option17-mode both --authorize --json --txt --html
```

Availability only:

```bash
isf --tool admin-finder -t https://example.com --option17-mode availability --authorize --json
```

Admin discovery only, deep profile, custom path:

```bash
isf --tool admin-finder -t https://example.com --option17-mode admin --admin-profile deep --admin-path /staff/login --authorize --html
```

Separate stage timeouts and request limits:

```bash
isf --tool admin-finder -t https://example.com --dns-timeout 3 --tcp-timeout 4 --tls-timeout 5 --http-timeout 8 --availability-retries 1 --admin-threads 2 --admin-delay 0.1 --admin-max-paths 40 --admin-max-total-requests 60 --authorize
```

Reports are saved under `~/.isf/reports/` with unique timestamped
filenames. JSON, TXT, and HTML contain the scan timestamp, target,
authorization confirmation, availability stages, passive sources, CMS
identification, tested paths, HTTP statuses, redirect destinations,
titles, confidence, evidence, errors/warnings, and final assessment.

## Sample report structure

```json
{
  "tool": "admin-finder",
  "title": "Website Availability + Admin Panel Discovery",
  "timestamp": "2026-12-13 10:55:00 UTC",
  "target": "https://example.com",
  "summary": "Availability: AVAILABLE. Admin panel discovery: ...",
  "results": [
    {"label": "Availability verdict", "value": "AVAILABLE"},
    {"label": "/wp-login.php", "value": "HTTP 200 - Confirmed Login Interface ..."}
  ],
  "extra": {
    "mode": "both",
    "authorization_confirmed": true,
    "availability": {
      "dns": {"status": "success", "ipv4": [], "ipv6": []},
      "tcp": {"status": "success"},
      "tls": {"status": "success", "certificate": {}},
      "http": {"status_code": 200, "redirects": []},
      "verdict": "AVAILABLE"
    },
    "admin_discovery": {
      "profile": "standard",
      "cms": [],
      "passive": {"candidates": [], "sources": []},
      "planned": 20,
      "checked": 20,
      "skipped": 0
    },
    "findings": []
  }
}
```

## Installation

certifi is installed with the existing ISF dependencies.
Use the existing ISF virtual
environment installation:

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
pip install -e .
```

## Testing

Run the Option 17 tests:

```bash
python3 -m pytest -q tests/test_option17_availability_admin.py
```

Run the complete ISF suite:

```bash
python3 -m pytest -q
```

The Option 17 unit tests mock DNS, TCP/TLS, and HTTP responses; they do
not depend on external websites.

## TLS trust store

Every Option 17 stage verifies against one resolved CA bundle:
the direct TLS probe, availability HTTP, passive discovery,
baseline creation and active path checks share the same trust
store, with hostname verification always on. Resolution order is
`--cafile`, then `REQUESTS_CA_BUNDLE` / `CURL_CA_BUNDLE` /
`SSL_CERT_FILE`, then the platform bundle (Termux
`$PREFIX/etc/tls/cert.pem`, Kali NetHunter Rootless and standard
Linux `/etc/ssl/certs/ca-certificates.crt`, Arch Linux bundle
paths), then the certifi bundle installed with ISF's Python
dependencies. This keeps verified HTTPS working on Kali
NetHunter Rootless, Termux, Android ARM64 and standard Linux.

An explicitly configured bundle that is missing or invalid stops
the scan as `INCOMPLETE` with `TLS_CA_BUNDLE_MISSING` /
`TLS_CA_BUNDLE_INVALID` before any request is made. Certificate
failures report `TLS_CERTIFICATE_VERIFICATION_FAILED` with a
specific `tls_reason` (`certificate_expired`,
`certificate_not_yet_valid`, `hostname_mismatch`,
`self_signed_certificate`, `untrusted_issuer`) and remediation.
Verification is never disabled and there is no unverified
fallback. A baseline that cannot be created is reported as
`INCOMPLETE` (`scan_status`, `admin_discovery.status`), never as
a successful discovery; a partially failed baseline is reported
as `INCOMPLETE (partial baseline)`.

For an authorized private CA or local test server:

```bash
isf --tool admin-finder -t https://example.com --cafile /path/to/ca-bundle.pem --authorize
```
