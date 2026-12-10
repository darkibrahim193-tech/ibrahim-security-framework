# Quality Assurance (Phase 6)

Phase 6 of ISF v8.0.0: Python compatibility, ARM64 /
NetHunter readiness, CI/CD, a full security audit of the framework
itself, and controlled integration tests.

## Device self-check (phone / NetHunter / ARM64)

One offline command verifies the installation on the device —
Python version, platform, dependencies, terminal size/encoding,
core modules, the 60-tool registry, report rendering (JSON/PDF/
SARIF) and the SSRF/scope guards. No network is used.

```bash
python3 main.py --self-check
```

or, when ISF is installed as a command:

```bash
isf --self-check
```

Every line is `PASS`, `WARN` or `FAIL` with the measured value.
The exit code is 0 only when nothing failed. Optional dependencies
(`phonenumbers`, `PyYAML`, `dnspython`, `pyfiglet`) report `WARN`
when missing because ISF degrades cleanly without them; `rich`
and `requests` are required.

## Python compatibility

- Declared range: **Python 3.9 or newer**
  (`requires-python = ">=3.9"` in `pyproject.toml`, badge and
  install text in the README say the same).
- CI runs the full offline suite on Python **3.9, 3.10, 3.11,
  3.12 and 3.13** (3.9 on `ubuntu-22.04`, the rest on
  `ubuntu-latest`), plus a ruff lint job targeting `py39` so
  newer-only syntax is flagged before it ships.
- Runtime dependencies stay inside the declared range:
  `rich`, `pyfiglet`, `requests`, `dnspython`, `phonenumbers`,
  `PyYAML` (the last three degrade cleanly when absent).

## CI/CD

`.github/workflows/ci.yml` has three jobs:

1. **lint** — ruff (syntax + pyflakes rules, `py39` target) and a
   compile check.
2. **test** — the Python matrix above; each leg installs
   dependencies, compile-checks, runs `isf --self-check`, then the
   offline pytest suite with a 70% coverage floor.
3. **release-zip** — tag builds (`v*`) only, after lint + test:
   packages the tagged source as `ISF-v<version>.zip` and uploads
   it as a workflow artifact. It never publishes a release; the
   GitHub Release is created manually after checking the artifact.

The workflow runs with `permissions: contents: read` and uses no
secrets.

## Security audit highlights (Phase 6)

- **DNS-layer scope**: names a tool resolves itself — subdomain
  finder candidates and wildcard probes, DNS lookup records
  (including `_dmarc.<domain>`), DNS timing queries, IP-version
  resolution, and direct-socket target resolution — are checked
  against the declared scope before the resolver is touched.
  Out-of-scope names are counted and reported, never resolved.
  Declare `*.example.com` in the scope to enumerate subdomains.
- **Manifest XML**: `DOCTYPE`/`ENTITY` declarations are refused
  before parsing (entity-expansion protection).
- **Password audit**: the password prompt hides input, and the
  report mask shows no password characters at all.
- **Bounded local inputs**: profile/scope JSON, plugin manifests
  and state, config and quarantine metadata are size-capped;
  plugin file hashing streams and never follows symlinks; APK
  signature verification enforces the same 500 MB cap as APK
  analysis before reading the file.
- **API mode bounds**: handler timeout, one request per
  connection, capped job queue and retained-job table, bounded
  rate-limiter table.
- Verified clean in the audit: no `shell=True`, no unsafe
  deserialization, TLS verification stays on (the SSL tool's
  non-verifying retry only reads a presented certificate and
  reports the chain as failed), all 24 active tools behind the
  authorization gate, no hardcoded secrets, no Facebook link.

## Integration tests

`tests/test_phase6_qa.py` chains the phases end to end, fully
offline: profile + scope scan rendered to JSON/HTML/TXT/PDF/
SARIF/evidence with identical finding counts, API job to JSON +
SARIF report, plugin enable -> run -> disable, and a synthetic
APK through deep manifest analysis into JSON/PDF/SARIF reports.
