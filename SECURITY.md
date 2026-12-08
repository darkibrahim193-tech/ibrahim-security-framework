# Security Policy

## Authorized testing only

ISF is a defensive learning and authorized-testing toolkit. Use it **only on
systems you own or are explicitly authorized to test**. Unauthorized
scanning, probing or access is illegal in most countries. DARK IBRAHIM is
not responsible for any misuse.

## Reporting a vulnerability

If you find a security problem in ISF itself (for example a command-injection
or SSRF issue in one of the tools), please report it responsibly:

1. **Do not** open a public GitHub issue with exploit details.
2. Send a message to the author on Telegram: **https://t.me/Hunter_1B4H14**
   — describe the issue, the affected tool and the ISF version.
3. Give the author reasonable time to fix it before any public disclosure.

## What ISF does to stay safe

- **SSRF protection (v5.0.2)** — every tool that fetches a *user-supplied* URL goes through `safe_fetch()` in `isf/core/utils.py`: the scheme and hostname are validated, the host is resolved with a real timeout, and any loopback, private, link-local, reserved, multicast or cloud-metadata address (including 169.254.169.254) is refused. The TCP connection is pinned to an address from that validated resolution — the hostname is never resolved a second time for the connection, while the Host header, TLS SNI and certificate hostname check use the original hostname; `safe_post()` applies the same pinning to POST requests. Redirects are re-validated and re-pinned hop by hop (max 5 hops), responses are capped at 1 MB, and connect+read timeouts are always set. A validation failure never silently weakens security — the fetch is refused. The `--allow-private` CLI flag is the only opt-in for local testing, and it must be passed explicitly.
- **Fixed-host API calls (reviewed 2026-12-03)** — three calls do not go through `safe_fetch()` because they never fetch a user-supplied URL: GitHub username search (`api.github.com/users/<validated-username>`), MAC vendor lookup (`api.macvendors.com/<validated-MAC>`) and the release update check (fixed `api.github.com/.../releases/latest` URL, strict version parsing). Each uses a validated input, a timeout and TLS verification (verify on, never disabled). `ip_api_lookup()` additionally validates the IP inside the helper before interpolating it into the request path.
- **Hardening (2026-12-03, see `docs/security-audit.md`)** — quarantine stored names are validated against path traversal and symlinked quarantine directories/files are refused; APK analysis caps total decompressed size (1 GB), entry count and manifest size before decompressing (ZIP-bomb protection); forensic logs are size-capped (100 MB) and streamed; device reports, connections files, IOC rules and observables files are size-capped before reading; IOC URL patterns over 500 chars or with nested quantifiers are dropped (ReDoS guard); binary-manifest component detection no longer uses substring matching.
- The IP Pinger validates host input and rejects leading `-` and shell
  characters, so a target can never be turned into a shell argument.
- All network calls use timeouts (including DNS resolution, which runs
  in a worker thread with a real deadline) and are wrapped in error
  handling; a failed request prints a friendly message instead of
  crashing the menu.
- The WHOIS tool validates IANA referrals before connecting to them
  (valid public hostname only) and never stores the raw WHOIS reply in
  reports, because it can contain registrant names, emails and
  addresses.
- Server-controlled strings (banners, headers, DNS records, ping
  output) are rendered as plain text in the terminal, so they cannot
  inject terminal markup.
- No hardcoded secrets. ISF needs no API keys; any future optional key would
  come only from an environment variable, never from the code.
- The update checker only reads the public GitHub releases API over
  HTTPS and fails silently when offline.
- The JWT decoder only decodes tokens — it never verifies signatures and
  says so in its output. Never paste a production token into any tool.
