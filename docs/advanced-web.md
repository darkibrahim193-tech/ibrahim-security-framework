# Advanced Web Security checks (Phase 2)

Phase 2 of ISF v8.0.0 adds five advanced web check
families **inside existing tools** — this phase added no new tool
number (the menu is now 01-60 + Exit 61, with tools 42-51 from the
separate Advanced Web Security pack). Every check needs the same
authorization as the host tool (menu prompt, or `--authorize` in CLI
mode), sends GET requests only through the SSRF guard, is
rate-limited and request-capped, and reports POTENTIAL CANDIDATE /
configuration findings with evidence and confidence in the unified
finding schema.

## Where each check lives

| Family | Host tool | How to run |
| --- | --- | --- |
| API Security analysis | `vuln-scan` (23) | `--advanced-web` |
| CSRF analysis | `vuln-scan` (23) | `--advanced-web` |
| IDOR / BOLA | `vuln-scan` (23) | `--idor-url` + `--account-a` + `--account-b` |
| SSTI detection | `sqli-xss` (24) | `--advanced-web` |
| Advanced XSS analysis | `sqli-xss` (24) | `--advanced-web` (mode xss/both) |

In the menu, both tools ask whether to run the advanced checks
(default no). For IDOR/BOLA the menu asks for object URLs and reads
the two account headers without echoing them.

## Examples

```bash
isf --tool vuln-scan -t https://example.com --advanced-web --authorize
isf --tool sqli-xss -t 'https://example.com/search?q=1' --advanced-web --authorize
isf --tool vuln-scan -t https://example.com --authorize \
  --idor-url https://example.com/api/orders/1001 \
  --account-a 'Cookie: session=<account-a-session>' \
  --account-b 'Cookie: session=<account-b-session>'
```

Account headers are used for the IDOR requests only. They are never
printed, logged or saved in reports; evidence carries statuses,
sizes, similarity and sensitive field **names** — never values.

## What each check does

- **API Security** — fetches the target plus a small curated list of
  well-known API paths (docs/schema, users, admin, config, debug,
  GraphQL, OIDC discovery, health) on the same origin, GET only. A
  soft-404 baseline keeps SPA fallbacks from being reported as
  exposed endpoints. Reports exposed API documentation,
  unauthenticated sensitive fields, CORS policy on API responses,
  missing `X-Content-Type-Options`, cacheable sensitive responses,
  verbose error detail, authentication-gated paths and rate-limit
  signals. Probing stops if the target answers HTTP 429.
- **IDOR / BOLA** — compares each user-supplied object URL (owned by
  account A) as account A, account B and unauthenticated. A
  candidate needs account B (or an unauthenticated request) to
  receive a response closely matching account A's. IDs are never
  enumerated and credentials are never guessed; at most 10 object
  URLs, same host only.
- **SSTI** — sends one harmless arithmetic expression per template
  syntax family (Jinja2/Twig, FreeMarker/EL, Ruby/Thymeleaf,
  ERB/EJS, Thymeleaf inline, Smarty) per parameter, with a
  plain-text control. A candidate needs the computed product in the
  probe response and absent from baseline and control. No
  attribute-access, file or command payloads are ever sent.
- **CSRF** — passive analysis of the fetched page: POST forms
  without a token-like field, state-changing GET forms, and session
  cookie SameSite/Secure/HttpOnly attributes. No form is submitted;
  Origin/Referer enforcement is reported as not actively tested.
- **Advanced XSS** — reflects one harmless unique marker with
  context characters per parameter (no script tag, nothing that
  reads cookies or session data) and classifies the reflection
  context (script, quoted/unquoted attribute, URL attribute, HTML
  text, comment) plus encoding. Inline and same-host external
  scripts are scanned statically for DOM source+sink signals.
  Stored XSS is reported as not tested — no content is submitted
  for storage.

## Safety rules

- Authorized targets only; the shared authorization gate runs
  before any advanced request.
- All traffic goes through `safe_fetch` (SSRF validation, pinned
  connections, redirect control, capped bodies); `--allow-private`
  is for your own local lab only.
- Findings are candidates with evidence and confidence — verify
  manually before treating any of them as a confirmed issue.
