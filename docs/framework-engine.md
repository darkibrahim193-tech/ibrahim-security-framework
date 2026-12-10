# Framework Engine — Profiles, Scope, API Mode, Plugins

Phase 5 of ISF v8.0.0. Every engine feature plugs into
the CLI and the existing tools, and plugin tools stay CLI-only, so
the core menu numbering is unchanged by this phase (the menu is now
**01-60 + Exit 61**, with tools 42-51 from the Advanced Web Security
pack). With no profile and no scope, behaviour is exactly
as before.

## Scan profiles

```bash
isf --list-profiles
isf --tool vuln-scan -t example.com --profile standard --authorize
isf --tool sqli-xss -t 'https://example.com/search?q=1' --profile deep --authorize
```

| Profile | Check families | Max requests | Timeout | Rate |
|---|---|---|---|---|
| `quick` | headers | 20 | 5s | 2/s |
| `standard` | headers, api, csrf, sqli, xss | 60 | 10s | 5/s |
| `deep` | headers, api, csrf, ssti, sqli, xss, advanced-web | 200 | 15s | 5/s |

A profile controls which advanced check families run inside the
host tools (`vuln-scan`: API security + CSRF; `sqli-xss`: SSTI +
advanced XSS, and the SQLi/XSS mode), plus the request budget,
timeout, rate limit, parameter cap, page cap and probe delay.
Explicit CLI flags (`--advanced-web`, `--max-requests`,
`--max-params`, `--mode`) always win over the profile. The host
tool's base scan always runs.

Custom profiles are JSON (`--profile-file`):

```json
{
  "name": "lab",
  "description": "My lab profile",
  "checks": ["headers", "csrf"],
  "max_requests": 30,
  "timeout": 8,
  "rate_limit_per_sec": 3,
  "max_params": 4,
  "crawl_depth": 1,
  "max_pages": 20,
  "min_delay": 0.3
}
```

A file may also hold several: `{"profiles": {"lab": {...},
"audit": {...}}}` and `--profile lab` picks one. An unknown profile
or an invalid file is a clean error — no scan starts.

## Scope manager

Declare exactly what may be contacted. Enforcement is in the
shared fetch layer, so an out-of-scope URL, host or path — including
a redirect that leaves scope — is refused **before** any DNS or
network contact, with a clear `Scope blocked` result. Scope never
replaces authorization: active tools still need `--authorize`
(CLI) or the menu confirmation.

```bash
isf --tool vuln-scan -t https://example.com/app --authorize \
  --scope-host example.com --scope-host '*.example.com' \
  --scope-path /app --scope-exclude-path /app/admin \
  --scope-max-requests 50 --scope-rate 3
```

- `--scope HOST` / `--scope-host HOST` (repeatable): allowed hosts.
  `example.com` matches only that host; `*.example.com` matches
  subdomains at any depth but **not** the apex (list both when both
  are in scope).
- `--scope-path PATH` (repeatable): allowed path prefixes
  (`/app` matches `/app` and `/app/...`, not `/application`).
- `--scope-exclude-path PATH` (repeatable): excluded prefixes;
  exclusions always win. Percent-encoded traversal is decoded and
  normalised before judging.
- `--scope-max-requests N`: hard request budget for the run
  (redirect hops count).
- `--scope-rate RPS`: rate limit in requests per second.
- `--scope-file scope.json`: the same settings as JSON; CLI flags
  extend the file.

```json
{
  "allowed_hosts": ["example.com", "*.example.com"],
  "allowed_paths": ["/app"],
  "excluded_paths": ["/app/admin"],
  "max_requests": 50,
  "rate_limit_per_sec": 3
}
```

When a profile and a scope are combined, the stricter request cap
and rate win. A profile alone also enforces its cap/rate at the
fetch layer. Note the scope covers *every* fetch, including
fixed-host lookups (for example the NVD CVE API): if that host is
not in scope the lookup is reported unavailable, never faked.

## API mode (local automation)

```bash
isf --api                      # 127.0.0.1:8765, token generated + shown once
ISF_API_TOKEN='a-long-secret-token' isf --api --api-port 9000
```

Security defaults are mandatory:

- Binds `127.0.0.1` only by default. A non-loopback bind needs
  **both** `--api-allow-remote` **and** `ISF_API_TOKEN` set in the
  environment; otherwise the API refuses to start.
- Every endpoint requires the token:
  `Authorization: Bearer <token>` (or `X-ISF-Token`). The token is
  never hardcoded, never logged, never returned in a response.
- JSON only, 64 KB body cap, per-client rate limit, clean JSON
  errors, secrets redacted in responses.
- Jobs reuse the existing tools — no extra scanning capability.
  File paths, account headers and `--allow-private` are not
  accepted over HTTP. Jobs run one at a time.

| Endpoint | Purpose |
|---|---|
| `GET /health` | service + version |
| `GET /tools` | the 60 core tools |
| `GET /profiles` | built-in scan profiles |
| `POST /jobs` | start a job (see below) |
| `GET /jobs/<id>` | status, report when done |
| `GET /jobs/<id>/report?format=json\|sarif` | report export |

```bash
curl -H "Authorization: Bearer $ISF_API_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"tool":"vuln-scan","target":"https://example.com",
          "authorize":true,"profile":"standard",
          "scope":{"allowed_hosts":["example.com"]}}' \
     http://127.0.0.1:8765/jobs
```

A tool that contacts an external target needs `"authorize": true`
in the job, and the scope is enforced exactly as on the CLI — an
out-of-scope target is refused before the job is queued.

## Local plugins

Plugins live only in a local directory you control (`./plugins`
in the repository, else `~/.isf/plugins`; override with
`--plugins-dir` or `ISF_PLUGINS_DIR`). ISF never downloads,
installs or auto-updates plugins.

```bash
isf --plugin-list
isf --plugin-info example-text-hash
isf --plugin-enable example-text-hash
isf --plugin-run text-hash --text hello
isf --plugin-disable example-text-hash
```

- Discovery reads manifests only — a disabled or incompatible
  plugin is never imported or executed.
- Enable/disable persists in `~/.isf/plugin-state.json`
  (atomic write, owner-only permissions).
- `--plugin-info` shows the SHA-256 of every plugin file plus a
  combined digest, so you can verify what you enabled.
- One broken plugin is reported and skipped; ISF keeps working.
  A plugin tool slug that collides with a core tool is refused.
- Enabled plugin tools are **CLI-only** (`--plugin-run`); the menu
  also lists plugins with the `plugins` command. Core menu
  numbering (01-60 + Exit 61) never changes.

### Writing a plugin

```
plugins/my-plugin/
  plugin.json
  my_plugin.py
```

```json
{
  "name": "my-plugin",
  "version": "1.0.0",
  "author": "Your Name",
  "description": "What it does.",
  "entry_point": "my_plugin:register",
  "isf_version": ">=7.0,<9.0",
  "requires_authorization": false
}
```

```python
def _run(ctx):
    text = ctx.options.get("text") or ""
    return {"rows": [{"label": "Length", "value": str(len(text))}],
            "summary": "Done."}

def register():
    return [{"slug": "my-tool", "name": "My Tool",
             "description": "Example.", "run": _run}]
```

`run(ctx)` receives the ISF `ToolContext` and returns a
`ToolResult` or `{"rows": [...], "summary": "..."}`. Set
`requires_authorization: true` when the tool contacts an external
target — `--plugin-run` then requires `--authorize`, and profile /
scope flags apply to plugin runs exactly as to core tools. The
shipped `example-text-hash` plugin (offline text hashing, disabled
by default) is a complete working example.
