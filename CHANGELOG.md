# Changelog

## [Unreleased] - Stabilization batches 1-9 (v8.0.0, no version change)

60 tools, menu 01-60 + Exit 61 unchanged. Tests: **1662 passed**.

- **License (12 December 2026)**: ISF remains completely free to use,
  now under the DARK IBRAHIM Free Use License v1.0 (see LICENSE and
  NOTICE.md): free personal, educational, research, and authorized
  security-testing use; sharing and modified versions must credit
  DARK IBRAHIM as original author and stay free; selling ISF or
  rebranding it as another author's work is prohibited. Copies
  obtained before 12 December 2026 under the MIT License remain
  under MIT for those copies only.

- **Option 17 TLS trust-store fix**: availability, passive
  discovery, baseline creation and active checks now verify
  against one resolved CA bundle (`--cafile`, then
  `REQUESTS_CA_BUNDLE`/`CURL_CA_BUNDLE`/`SSL_CERT_FILE`, then the
  Termux/NetHunter/Linux/Arch platform bundle, then certifi),
  with hostname verification always on and no unverified
  fallback. Missing/invalid bundles and certificate failures
  report specific TLS reasons, and a failed baseline is reported
  as INCOMPLETE. certifi is now a direct dependency.

- **Option 17 professional upgrade**: the existing Admin Panel
  Finder (menu 17, slug `admin-finder`) now integrates a Website
  Availability & Connectivity Analyzer with DNS IPv4/IPv6, TCP,
  verified TLS/certificate, HTTP status/header/content-type,
  redirect-chain, alternate-scheme and detailed error diagnostics.
  Admin discovery is passive-first (homepage links/forms, robots.txt,
  sitemap.xml, referenced JavaScript), identifies WordPress, Joomla,
  Drupal, Magento, Laravel, Django, cPanel and Plesk, preserves the
  original 20-path standard profile, adds an explicit deep profile,
  custom paths, request budgets, bounded concurrency/delay, HTTP 429
  and confirmed HTTP 403 stop behaviour, professional classifications
  with confidence, and JSON/TXT/HTML report data. No new dependency.
  See `docs/option17-availability-admin-discovery.md`.

- **Batch 1**: web-security pack HTTP client opens http/https URLs
  only, on entry and every redirect hop, with no file/ftp/data
  handler; evidence redaction consumes full inline header values,
  compound secret names, escaped-JSON assignments and multi-word
  password values without redacting innocuous names.
- **Batch 2**: a WAF-blocked (403) baseline scan reports
  incomplete/inconclusive with per-module attempted/completed/
  blocked accounting; pack modules confirm only with control/
  canary differential evidence and honest per-finding confidence;
  tool 43 XSS classes are Confirmed / Probable / Possible /
  Informational; redirects stay inside the declared origin and
  credentials are never sent cross-origin/port.
- **Batch 3**: the SQLi/XSS engine probes GET / query parameters
  only by default — POST forms and JSON inputs need the explicit
  `--probe-post-forms` opt-in, and state-changing or
  hidden-field-heavy forms are skipped with reasons; XSS
  reflection requires the unescaped marker in an executable
  script context; coverage is keyed by endpoint + parameter.
- **Batch 4 (Android resource safety)**: AXML string-pool
  amplification and APK double-decompress/read-before-cap
  bounds; v1 duplicate entries, weak digests and corrupt deflate
  handling; quarantine move/symlink/permissions; ADB bounded
  capture with UNKNOWN verdicts; plugin crash isolation, verdict
  parsing and duplicate-indicator handling.
- **Batch 5 (DNS/WHOIS completion)**: shared DNS engine outcomes
  classified and reported exactly (answered vs not checked),
  WHOIS transport reliability, and subdomain/DNS tool reporting
  aligned with the engine statuses.
- **Batch 6 (findings accuracy)**: header grading treats CSP
  nonce/hash policies as strong, excludes not-applicable headers
  from the score denominator (a perfect applicable set scores
  100) and reports HSTS preload as optional/informational; an
  all-403 Admin Finder scan is WAF-inconclusive instead of
  access-restricted candidates; Open Redirect reports
  inconclusive when every payload request fails and recognises
  backslash / triple-slash external redirects; AXFR with zero
  records is inconclusive, a DKIM record without `p=` is not
  revoked, and takeover CNAME matching is label-boundary exact;
  legacy TLS distinguishes server rejection from inconclusive
  probes, and tool 58 reports certificate checks separately
  from actual protocol negotiation; the vulnerability scanner
  never presents an incomplete check (NVD unavailable or unknown
  version) as 100/SAFE/current; EXIF parsing survives crafted
  GPS offsets and reads the Exif sub-IFD.
- **Batch 6 (safety/robustness)**: IP Pinger enforces scope
  before pinging; external-plugin enablement is bound to the
  approved file SHA-256 (changed files need re-approval) with
  strict `"false"` parsing; `safe_fetch` has one total deadline
  across DNS, redirect hops, pinned addresses and the body read,
  and non-idempotent POSTs are never retried automatically; API
  mode returns 401 for a non-ASCII token and caps handler
  threads; engine config rejects NaN/Inf and clamps absurd rate
  limits; report/log/config files are written 0600 in 0700
  directories without following symlinks.
- **Batch 6 (tool 13 + Low list)**: Google dorking de-duplicates
  queries, sanitises custom keywords, adds file-extension
  templates, validates search URLs and records generated
  queries as not verified (a query alone never proves a file
  exists); exact overall-status labels (scope-blocked/NXDOMAIN),
  PTR NXDOMAIN reported as answered, qualified SPF mechanisms
  counted, DMARC `sp=` never read as `p=`, public-IP fallback
  answers validated as public, malformed CWE / NaN CVSS handled
  without crashes or invalid JSON, `threads: 0` config clamped,
  sessions closed, non-finite password length rejected cleanly,
  reverse DNS bounded by a timeout, and PEP 668
  virtual-environment install hints.
- **Batch 6 (packaging/CI)**: bundled IOC rules ship as package
  data so `pip install .` includes them; `PyYAML` and
  `phonenumbers` are optional extras (`pip install ".[full]"`,
  inside a virtual environment) with built-in fallbacks, so a
  core install does not depend on them; CI lint covers `tests/`
  and coverage is scoped to the shipped `isf/` package.

- **Batch 7 (Technology Detector, tool 20)**: evidence-based
  detection across 37 technologies (servers, CDN/WAF, frontend,
  backend, CMS, analytics, libraries) with category,
  CONFIRMED/POSSIBLE/NOT DETECTED/ERROR status, confidence 0-100
  with High/Medium/Low bands, exact evidence with source
  (header/HTML/JS/cookie/URL) and resource path, and versions only
  from reliable metadata (exact vs estimated, never guessed).
  Google Tag Manager and Google Analytics are judged
  independently; a single weak signal stays POSSIBLE with
  insufficient evidence; conflicting evidence and unknown
  server/generator values are reported, repeated fingerprints are
  de-duplicated, and one broken rule never stops the catalog.
  Version disclosure, missing security headers and debug metadata
  are passive configuration observations, separate from any
  vulnerability claim. Fetch failures are classified (DNS, TLS,
  timeout with one retry, redirect, invalid URL, blocked) behind
  the existing authorization gate and `safe_fetch` SSRF/IP-pinning;
  the output table is Technology|Category|Status|Version|
  Confidence|Evidence with summary counts, and the full
  per-technology structure rides in report `extra` for
  JSON/HTML/TXT/PDF/SARIF/evidence.


- **Batch 8 (Professional CORS Security Analyzer, tool 21)**:
  controlled-origin GET probes (unrelated, `null`, same-origin and
  an optional `--expected-origin`) plus a safe OPTIONS preflight,
  with no credentials ever sent, behind the existing authorization
  gate and `safe_fetch`/`safe_options` SSRF/IP-pinning with TLS
  verification on. Full parsing of allow-origin (missing /
  wildcard / exact / reflected / `null` / multiple-malformed),
  allow-credentials, allow-methods/headers, max-age,
  expose-headers and `Vary: Origin`; reflection is distinguished
  from a fixed allowlist across probes, the preflight is compared
  with the actual GET response, redirect hops record their CORS
  headers, and failures are classified (DNS, TLS, timeout with one
  limited retry, redirect, invalid URL, blocked) without one
  failed probe stopping the rest. Verdicts are exactly
  POTENTIAL MISCONFIGURATION / REFLECTED ORIGIN DETECTED /
  WILDCARD ORIGIN DETECTED / CREDENTIALS CONFIGURATION RISK /
  NO CORS PERMISSION OBSERVED / CONFIGURATION APPEARS RESTRICTIVE /
  INCONCLUSIVE / ERROR, shown in a Field|Value table with
  confidence, evidence and reason per probe; findings stay
  configuration / potential-candidate observations in every
  report format (JSON/HTML/TXT/PDF/SARIF/evidence), with the full
  per-probe structure in report `extra`.

- **Batch 9 (Professional TLS & SSL Security Analyzer, tool 19)**:
  one shared TLS engine for tool 19 (`ssl-info`) and tool 58
  (`ssl-discovery`) with target normalisation (domain, URL,
  `host:port`, IPv4/IPv6, `--port` override) behind the existing
  authorization gate and SSRF/IP pinning (resolve once, every
  handshake pinned, SNI preserved). Real per-protocol handshake
  testing for SSLv2/SSLv3/TLS 1.0/1.1/1.2/1.3: SUPPORTED only on
  successful negotiation of that exact protocol, REJECTED only on
  a server alert, INCONCLUSIVE for timeouts/resets, and NOT
  TESTABLE when the local OpenSSL build cannot offer the
  protocol — never reported as a server rejection or as disabled.
  Legacy flagging, a weak-cipher-only TLS 1.2 offer, and
  per-version cipher analysis (key exchange, authentication,
  AES-GCM/CBC, ChaCha20-Poly1305, hash role MAC/PRF/HKDF, key
  size, forward secrecy; certificate signature, handshake
  signature and cipher hash kept as separate fields).
  Certificate validation (subject/issuer/serial/validity and
  days remaining with 30/15/7-day and expired warnings, exact vs
  wildcard SAN hostname matching, signature algorithm, public-key
  algorithm/size, self-signed) and chain analysis
  (leaf/intermediate/root where enumerated, issuer
  relationships, completeness, expired intermediates,
  missing-intermediate suspicion; server-supplied never trusted,
  trust only from the verified handshake against the system
  trust store, unverified inspection clearly separated). Extras
  report ALPN, compression, secure renegotiation, session
  resumption, OCSP stapling, Certificate Transparency and SNI
  behavior as SUPPORTED / NOT SUPPORTED / NOT TESTED, with a
  missing optional feature never a finding. Certificate and
  protocol verdicts are judged independently (SECURE
  CONFIGURATION OBSERVED / LEGACY TLS ENABLED / WEAK CIPHER
  DETECTED / CERTIFICATE EXPIRED / CERTIFICATE EXPIRING /
  CERTIFICATE VALID / HOSTNAME MISMATCH / TRUST VERIFICATION
  FAILED / INCONCLUSIVE / ERROR) in Certificate Validation, TLS
  Protocol Analysis (Protocol|Status|Cipher|Assessment), Cipher
  Analysis, Certificate Chain and Security Findings sections,
  with the full structure in report `extra` for
  JSON/HTML/TXT/PDF/SARIF/evidence. IPv6 SAN matching compares
  addresses, not text. Tests use real loopback TLS fixtures with
  in-test generated certificates (legacy-only, weak-cipher,
  expired, self-signed, wildcard, missing-intermediate, SNI,
  IPv6 servers) plus classification tests for SSLv2/SSLv3 and
  expired intermediates, which the local OpenSSL cannot serve.

## [8.0.0] - 2026-12-10 - NEXT GENERATION SECURITY FRAMEWORK

All six roadmap phases are built and tested. ISF stays free
through v8.0.8. 60 tools, menu 01-60 + Exit 61.
Tests: **1185 passed**.

- **Advanced Information Gathering — tools 52-60**: nine new
  tools in their own **Advanced Information Gathering** menu
  category (51 + 9 = **60 tools**, Exit 61; tools 01-51 keep
  their numbers): SpiderFoot Integration (JSON/CSV export import
  plus run mode for an installed SpiderFoot), Subdomain
  Discovery (crt.sh + extended wordlist, wildcard detection,
  takeover candidate signals), DNS Enumeration (full record set,
  SPF/DMARC/DKIM/CAA, AXFR check on the zone's own nameservers),
  WHOIS Intelligence (age/expiry signals), IP Intelligence
  (reverse DNS, ASN/geo/hosting), Email Intelligence (MX/SPF/
  DMARC, disposable/role signals, Gravatar), SSL Certificate
  Discovery (SANs, TLS version/cipher, legacy-TLS and CT-log
  discovery), OSINT Report Generator (tools 53-58 aggregated)
  and JSON/HTML Export. Detection/reporting only,
  authorization-gated network tools, existing dependencies only.
  Guide: `docs/advanced-information-gathering.md`.
- **Advanced Web Security pack v2.0.2 — tools 42-51**: ten
  professional analyzers in their own **Advanced Web Security**
  menu category: SQLi Analyzer, XSS Analyzer, CSRF Checker,
  IDOR/BOLA Checker, SSRF Detector, SSTI Detector, Path Traversal,
  Smuggling Config, Misconfig Scanner, API Security. Detection
  only, authorization-gated, Python standard library only, local
  lab + self-test included. v2.0.2 fixes: lab request counting
  (the permission-refusal zero-request check is real), an
  unreachable target reports scan-incomplete instead of no
  findings, and the pack HTTP client pins each connection to a
  validated address (resolve once, public unless
  `--allow-private` for the configured target, Host/SNI/
  certificate hostname preserved, redirects re-validated and
  re-pinned per hop). Engine: `isf/web_security/`; guide:
  `docs/advanced-web-security-pack.md`.

- **CLI robustness fixes**: non-UTF-8 console encodings no longer
  crash `--list` or the menu (unencodable characters are replaced);
  `--api-port` is validated to 1-65535 with a clean error; a missing
  home directory falls back instead of stopping startup, and quoted
  `"false"`/`"no"`/`"0"` config booleans parse as false; empty
  `--tool`/`--plugin-*` values are a clean error instead of opening
  the menu; a failed report save exits non-zero; Android menu
  prompts cancel cleanly on EOF/Ctrl-C; subprocess output is decoded
  with replacement; ANSI/ESC sequences are stripped from untrusted
  strings in console and TXT report output.
- **Phase 1 — Core Hardening**: every HTTP path through the SSRF
  guard (fixed-host APIs included), pinned socket tools (SSL,
  WHOIS), strict domain/host validation, clean escaped errors,
  unified finding schema with evidence + confidence,
  false-positive fixes (CORS, CVE candidates), one authorization
  gate on all 24 active tools.
- **Phase 2 — Advanced Web Security**: API security + passive CSRF
  and two-account IDOR/BOLA in `vuln-scan`; SSTI (safe arithmetic
  probes) + advanced XSS context/DOM analysis in `sqli-xss`.
  Authorization-gated, GET-only, candidate findings with evidence.
- **Phase 3 — Android Intelligence**: read-only ADB audit of your
  own device in `device-audit`, APK signer certificate detail +
  debug-certificate detection + rotation history, deep manifest
  analysis (exported components, deep links, flags, dangerous
  permission combinations).
- **Phase 4 — Professional Reporting**: CVSS v3.1 + CWE per
  finding, SARIF 2.1.0, stdlib-only PDF report, redacted
  SHA-256 evidence bundle; JSON/HTML/TXT/PDF/SARIF/evidence all
  render from one finding list with identical counts.
- **Phase 5 — Framework Engine**: scan profiles
  (quick/standard/deep/custom), scope manager enforced before any
  network contact, loopback + token local API mode, local-only
  plugin management with manifest + SHA-256.
- **Audit fixes**: fresh-environment test hermeticity, blind-SQLi
  boolean probes append to the original value, report redaction
  enforced in every export format (JSON/HTML/TXT/PDF/SARIF/
  evidence), `phonenumbers` lazy-loaded only when Phone Info runs
  (faster startup, far less RAM on phone), NetHunter `apt` install
  steps, and registry discovery no longer repeats warnings.
- **Phase 6 — Quality Assurance**: offline `--self-check` device
  verification, DNS-layer scope enforcement, full framework
  security audit fixes, CI matrix Python 3.9-3.13 with lint and
  tag ZIP packaging, controlled integration tests.

### Included in 8.0.0 - Phase 6 Quality Assurance (v8.0.0)

- **Device self-check** (`isf --self-check`): one offline command
  verifies Python version, platform, dependencies, terminal, core
  modules, the 41-tool registry, JSON/PDF/SARIF rendering and the
  SSRF/scope guards — built for the NetHunter/ARM64 phone test.
  Guide: `docs/quality-assurance.md`.
- **DNS-layer scope enforcement**: subdomain finder candidates and
  wildcard probes, DNS lookup (including `_dmarc.<domain>`), DNS
  timing, IP-version resolution and direct-socket target
  resolution are scope-checked before the resolver is touched;
  out-of-scope names are counted and reported, never resolved.
- **Security audit fixes**: manifest XML `DOCTYPE`/`ENTITY`
  refused before parsing; password-audit prompt hides input and
  the mask shows no characters; size caps on profile/scope JSON,
  plugin manifests/state, config and quarantine metadata; plugin
  hashing streams and never follows symlinks; APK signature
  verification enforces the 500 MB cap before reading; API mode
  handler timeout, one request per connection, bounded job queue
  and retained jobs.
- **CI/CD**: lint job (ruff, py39 target), test matrix Python
  3.9-3.13 with coverage floor and self-check, tag-only release
  ZIP artifact job; `permissions: contents: read`, no secrets,
  nothing auto-published.
- **Integration tests**: profile + scope scan to all report
  formats with identical counts, API job to report, plugin
  enable/run/disable, synthetic APK to report — fully offline.
- Version remains **7.9.0**; 41 tools, menu 01-41 + Exit 42.
  Tests: **1051 passed** (1025 Phase 5 baseline + 26 new Phase 6
  tests).

### Included in 8.0.0 - Phase 5 Framework Engine (v8.0.0)

- **Scan profiles** (`--profile quick|standard|deep`, `--profile-file` custom JSON, `--list-profiles`): check families inside the host tools (API/CSRF in `vuln-scan`, SSTI/advanced-XSS + mode in `sqli-xss`) plus request budget, timeout, rate limit, parameter/page caps and probe delay. Explicit CLI flags win; no profile means Phase 4 behaviour exactly; an invalid profile is a clean error and no scan starts. Engine: `isf/core/engine.py`.
- **Scope manager** (`--scope`/`--scope-host` exact + `*.example.com` wildcard, `--scope-path`, `--scope-exclude-path`, `--scope-file`, `--scope-max-requests`, `--scope-rate`): enforced in the shared fetch layer (`safe_fetch`/`safe_post` + pinned socket helper), process-wide so threaded tools cannot bypass it. Out-of-scope URLs/hosts/paths and redirects leaving scope are refused before DNS or any network contact (`SCOPE_BLOCKED`); budget/rate enforced per run; profile + scope combine stricter-wins. Scope never replaces the authorization gate.
- **API mode** (`--api`, stdlib only): binds 127.0.0.1 by default; non-loopback needs `--api-allow-remote` AND `ISF_API_TOKEN`; token required on every endpoint (env or generated-and-shown-once, never logged); `GET /health|/tools|/profiles`, `POST /jobs` (authorization flag + scope enforced, built-in profiles only, no file paths/account headers/allow-private over HTTP), `GET /jobs/<id>` and `/report?format=json|sarif`; JSON-only, 64 KB body cap, rate limit, redacted responses, jobs serialised reusing existing tools. Engine: `isf/core/api_mode.py`.
- **Local plugin management** (`--plugin-list/info/enable/disable/run`, `--plugins-dir`): manifest JSON (name/version/author/description/entry point/ISF compatibility) loaded only from a user-controlled local directory; no download/install/auto-update; disabled or incompatible plugins are never imported; enable state persisted atomically at `~/.isf/plugin-state.json` (0600); per-file + combined SHA-256 in `--plugin-info`; broken plugins isolated; core-slug collisions refused; enabled plugin tools are CLI-only so menu 01-41 + Exit 42 never changes. Example `example-text-hash` plugin shipped disabled. Engine: `isf/core/external_plugins.py`; guide: `docs/framework-engine.md`.
- Version remains **7.9.0**; 41 tools, menu 01-41 + Exit 42. Tests: **1025 passed** (972 Phase 4 baseline + 53 new Phase 5 tests).

### Included in 8.0.0 - Phase 4 Professional Reporting (v8.0.0)

- **CVSS v3.1 + CWE enrichment for every finding**: FIRST-spec base-score calculator (`isf/core/cvss.py`, verified against published example vectors) and a curated finding catalog (`isf/core/finding_catalog.py`, 50+ types across web/API, headers, Android and ADB) with a default vector and written rationale per type. Vectors are chosen per severity variant so the CVSS band matches the finding severity; unmapped types and severity variants with no meaningful base score get `cvss: null` with an explanatory note — no invented scores. CVE candidates carry the NVD-published score when available. CWE id/name/reference URL fill the schema everywhere; a producer-set CWE wins.
- **SARIF 2.1.0 export** (`--sarif`, menu `s`): one rule per finding type with CWE/CVSS properties and `security-severity`, one result per finding, level from severity, endpoint/target locations, stable `partialFingerprints`, candidates labelled.
- **PDF report** (`--pdf`, menu `p`): stdlib-only writer (no new dependency), cover header, executive summary with severity counts, findings table, per-finding CVSS/CWE/confidence/evidence/remediation detail, page-number footers.
- **Evidence management** (`--evidence`, menu `e`): credential redaction before saving (auth/cookie/API-key headers, secret assignments, Bearer/JWT, URL passwords, device serials), SHA-256 per evidence item, captured-at timestamp, source record, deduplication with an index; the bundle is saved alongside every report with findings.
- **Cross-format consistency**: JSON/HTML/TXT/PDF/SARIF/evidence all render from one prepared finding list; APK deep-manifest and ADB-audit findings now flow into the unified report findings. Guide: `docs/professional-reporting.md`. Version remains **7.9.0**; 41 tools, menu 01-41 + Exit 42. Tests: **972 passed** (936 Phase 3 baseline + 36 new Phase 4 tests).

### Included in 8.0.0 - Phase 3 Android Intelligence (v8.0.0)

- **ADB audit of your own device** inside `device-audit` (`--adb`, `--adb-serial`, `--adb-tcp IP:PORT`): explicit ownership confirmation before any command runs (menu prompt + serial pick, `--authorize` in CLI), fixed read-only queries only (`getprop`, `settings get`, lock state, package count), private/LAN network targets only, missing adb / no device reported plainly as unavailable, serial masked in results and reports. Checks verified boot, bootloader lock, security patch age, ADB-over-TCP and wireless/USB debugging exposure, developer options, screen lock, encryption and unknown-source installs, with unified-schema findings. Engine: `isf/android/adb_audit.py`.
- **APK signature deepening** in `apk-analyze`: per-signer certificate detail (subject, issuer, serial, validity, signature algorithm, key algorithm/size, SHA-256 fingerprint, self-signed signal), Android debug-certificate detection, weak signature algorithm and sub-2048-bit RSA flags, multiple-signer and certificate-chain reporting, and v3 proof-of-rotation signer history. VERIFIED / FAILED / UNSIGNED verdicts unchanged.
- **Deeper manifest analysis** (`manifest_deep`): exported component inventory with permission protection, browsable deep links with scheme/host/path and autoVerify state, provider authorities and grantUriPermissions, application flags (debuggable, allowBackup, cleartext, network security config, legacy external storage, extractNativeLibs, testOnly), device-admin/accessibility declarations, and dangerous permission combinations as confidence-scored potential candidates.
- Guide: `docs/android-intelligence.md`. Version remains **7.9.0**; 41 tools, menu 01-41 + Exit 42. Tests: **936 passed** (917 Phase 2 baseline + 19 new Phase 3 tests).

### Included in 8.0.0 - Phase 2 Advanced Web Security (v8.0.0)

- **Five advanced web check families inside existing tools** (menu stays 01-41 + Exit 42, still 41 tools): API Security analysis and passive CSRF analysis in `vuln-scan` (`--advanced-web`), two-account IDOR/BOLA in `vuln-scan` (`--idor-url` + `--account-a` / `--account-b`), SSTI detection and advanced XSS analysis in `sqli-xss` (`--advanced-web`). Engine: `isf/plugins/advanced_web.py`; guide: `docs/advanced-web.md`.
- **API Security**: target + curated well-known API paths (GET only, same origin), soft-404 baseline against SPA fallbacks, exposed docs/schema, unauthenticated sensitive fields (field names only in evidence), API CORS policy, missing `X-Content-Type-Options`, cacheable sensitive responses, verbose error detail, auth-gated paths and rate-limit signals; probing stops on HTTP 429.
- **IDOR/BOLA**: user-supplied object URLs compared as account A, account B and unauthenticated (max 10, same host). No ID enumeration, no credential guessing; account headers are never printed, logged or saved in reports.
- **SSTI**: harmless arithmetic probes across six template syntax families with a plain-text control — a candidate needs the computed product absent from baseline and control. No attribute, file or command payloads.
- **CSRF**: passive form/cookie analysis only (token field presence, state-changing GET forms, SameSite/Secure/HttpOnly); nothing is submitted, Origin/Referer enforcement is reported as not actively tested.
- **Advanced XSS**: harmless marker reflection with context classification (script / attribute / URL / HTML / comment) and encoding checks, static DOM source+sink signals in inline and same-host external scripts; stored XSS reported as not tested.
- All Phase 2 checks run behind the shared authorization gate, through `safe_fetch`, rate-limited and request-capped, with unified-schema POTENTIAL CANDIDATE / configuration findings.
- Version remains **7.9.0**; 41 tools. Tests: **917 passed** (875 Phase 1 baseline + 42 new Phase 2 tests, including a local-lab integration test).

### Included in 8.0.0 - Phase 1 Core Hardening (v8.0.0)

- **Every HTTP path through the SSRF guard**: the fixed-host API calls (NVD, GitHub username, username platforms, MAC vendor, IP lookup services, update check) now use `safe_fetch` — validated DNS, pinned connection, capped body, guarded redirects — like every user-target fetch already did.
- **Pinned socket tools**: SSL certificate fetch and WHOIS resolve and validate the host once and connect to the validated public address (SNI/query unchanged); private or metadata targets are refused unless `--allow-private` is given. WHOIS replies are size-capped with a wall-clock deadline.
- **Strict target validation**: shared `validate_domain` for DNS lookup/timing, subdomain finder, WHOIS and dorking (no spaces, control characters, empty labels or IP-as-domain reaching a resolver or query line); stronger `is_valid_host` (canonical IPs, label rules, bracketed IPv6); custom subdomain wordlist entries must be real DNS labels.
- **Clean errors everywhere**: user/server-controlled text is escaped before it enters Rich markup, so a target or error containing `[/foo]` can no longer crash the error path or restyle output; JSON reports survive bytes/set cells.
- **Unified finding schema**: findings carry title, severity, confidence (0-100), evidence, remediation, a CWE-ready field and status (`confirmed` / `potential_candidate` / `configuration` / `informational`) in JSON, HTML and TXT reports. Header findings are configuration findings; SQLi/XSS and CVE keyword matches are potential candidates with confidence.
- **False-positive fixes**: CORS wildcard origin with credentials is RISKY (browsers block credentialed wildcard reads), while a reflected `null` origin with credentials is VULNERABLE; CVE keyword matches are labelled POTENTIAL CANDIDATE; technology detection reports a confidence score.
- **Authorization gate unified**: every active tool uses the shared `require_authorization()` gate after target validation.
- **IPv6**: port scan and ping TCP fallback use the correct socket family for IPv6 targets.
- Version remains **7.9.0**; 41 tools. Tests: **875 passed** (801 baseline + 74 new Phase 1 tests).

### Included in 8.0.0 - 2026-12-04 - OPTION 24 SQLi/XSS PROFESSIONAL UPGRADE

- **SQLi / XSS Checker** (`sqli-xss`, menu 24) upgraded to a modular Web Input Discovery and SQL Injection Assessment Engine (`isf/plugins/sqli_engine.py`, ~1000 lines; `isf/plugins/ethical_tools.py` keeps `probe_sqli_xss`, `run_sqli_xss`, `detect_sqli_errors`, `reflection_found`, `SQLI_PROBES`, `XSS_TOKEN`, `MAX_TEST_PARAMS` as thin wrappers, so existing imports and tests keep working).
- **Input discovery**: GET query parameters (duplicates preserved, each name tested once with all occurrences replaced), HTML forms (GET + POST via stdlib `html.parser`, no new dependency), JSON inputs (top-level keys, depth <= 2), URL query parsing, input source tracking (`url-query` / `form-get` / `form-post` / `json` / `default`), and discovery coverage reporting (discovered, skipped and untested inputs each recorded with a reason).
- **SQLi assessment**: DB error patterns (12, was 9), baseline response comparison (status, length, body), boolean differential analysis (true condition must behave like the baseline, false must not), controlled response-time anomaly detection (timing is only measured — no SLEEP() / BENCHMARK() or delay-inducing payload is ever sent; a timing anomaly alone is inconclusive, never a finding), parameter-specific assessment, confidence scoring (db_error 70, reflected_token 65, boolean_differential 55) and false-positive reduction (errors already in the baseline are subtracted; XSS needs the token AND an unencoded `<script>` tag in the same reflection — see the B1 fix below).
- **Scope and safety**: explicit authorization via the shared `require_authorization()` gate before any request; all forms/actions restricted to the target host (out-of-scope form actions are skipped, out-of-scope redirects stop the scan); conservative rate limiting (0.3s between requests in menu/CLI mode); request limit (default 60, `--max-requests`); per-parameter limit (default 4, `--max-params` 1-20); timeout from the configured `ctx.timeout`; fail-fast transport (no retries on 429/5xx).
- **Coverage engine**: discovered / assessed / skipped / failed counts, coverage % (verified ÷ all known inputs — see the P0 fix below), inconclusive results with reasons, per-check failure reasons (timeout / blocked / connection / dns / http_403 / http_404 / http_500 / redirect / request_limit). Coverage is never reported as complete while inputs remain untested (`coverage_complete` is False when anything was skipped or failed).
- **P0 fixes (2026-12-04 audit, before upload)**:
  - **B1 (XSS false positive)**: `reflection_found()` now requires the token and an unencoded `<script>` tag to belong to the *same* reflection — the exact payload, or a `<script` tag within 64 characters after the token. A token echoed as plain text on a page that merely contains an unrelated `<script>` elsewhere is no longer a finding. `reflection_context()` also records the context (`html` / `tag_attribute` / `escaped_or_unrelated`) in the finding.
  - **B2 (blocked probes counted as completed)**: a probe that returns HTTP 403/404/500 or a 3xx redirect is now a FAILED probe (`probes_failed`, `complete` False), not a completed one. A scan whose probes were blocked reports `scan_incomplete` with 0% verified coverage — never `no_candidates` at 100%. A baseline HTTP 4xx/5xx also forces `scan_incomplete`.
  - **B3 (coverage %)**: `coverage_percent` is now verified coverage — inputs with at least one completed HTTP 2xx probe and no failed check, divided by *all* known inputs (discovered inputs plus inputs skipped at discovery, e.g. submit/file inputs). `verified_coverage_percent`, `verified` and `total` are also reported. The old assessed ÷ discovered formula could read 100% while inputs were skipped.
  - **B7 (timeout misclassified)**: `classify_fetch_error()` now unwraps the exception cause chain, so a `ReadTimeoutError` wrapped in a `ConnectionError` is classified `timeout`, not `connection`.
  - **B4 (CLI mode digits)**: `--mode 1` / `2` / `3` now map to `sqli` / `xss` / `both` in CLI mode too (previously they silently became `both`).
  - **B8 (findings lost in TXT/HTML)**: findings are now label/value rows in `run_sqli_xss` (parameter, method, confidence, severity and evidence visible in every format), and `render_txt()` / `render_html()` in `isf/core/report.py` now use the union of all row keys instead of only the first row's keys, so mixed rows can never render as empty cells again.
- **Reporting**: the full assessment dict is in every report (`ToolResult.extra["assessment"]` — JSON carries it verbatim; TXT already rendered `extra`; HTML now renders an "Extra details" section too). Verdicts: `no_candidates` / `potential_candidate` / `inconclusive` (new: baseline HTTP 4xx/5xx, empty body, ambiguous boolean result, timing anomaly) / `scan_incomplete`. Findings are always POTENTIAL CANDIDATE with confidence and severity Medium at most — findings carry confidence, severity and evidence. Report examples from a local lab server only: `docs/sqli-xss-examples/`.
- **CLI**: new flags `--max-params` and `--max-requests` for `sqli-xss` (wired through `isf/main.py`; plugin `cli_flags` updated so `validate_plugin_cli_flags` stays green). Menu behaviour unchanged (URL + mode prompts). Slug `sqli-xss`, menu number 24 and tool name unchanged.
- **Tests**: new `tests/test_sqli_xss_engine.py` (37 tests at first, 45 after the P0 fixes) — GET/POST/JSON discovery, duplicates, multiple parameters, empty responses, HTTP 403/404/500, timeouts, redirects (in-scope followed, out-of-scope stopped), false positives (baseline error, token without `<script>`, boolean both-like-baseline), scope enforcement, rate limiting, request limit, report generation, and a local `http.server` lab on 127.0.0.1 (vulnerable search, forms, JSON, redirect, 403). P0 regression tests added: XSS token as plain text + unrelated `<script>` is not a finding (B1); baseline 200 with all probes 403 is `scan_incomplete` at 0% coverage (B2); 1 assessed input + 1 skipped submit input is 50% verified coverage (B3); a timeout wrapped in a ConnectionError is classified `timeout` (B7); CLI `--mode 1` / `2` map to sqli / xss (B4); findings are visible in the TXT/HTML tables, not only in the JSON blob (B8). Existing tests updated only where behaviour intentionally changed: clean scans now send 5 probes per parameter (2 SQLi error + 2 boolean + 1 XSS, was 3); when the boolean true probe fails the false probe is skipped (4 attempts, not 5); a baseline HTTP 4xx/5xx or a blocked probe now gives `scan_incomplete` instead of `inconclusive`. Full suite: **680 passed** (measured 2026-12-04 after the P0 fixes; was 672 before them).
- **Docs**: new `docs/sqli-xss.md` (capabilities, coverage notes, Kali NetHunter Rootless install + verify steps).

### Notes (Option 24)
- Findings are POTENTIAL CANDIDATE with confidence and evidence. Probes are non-destructive: no exploitation, no data extraction, no authentication bypass.
- Discovery covers GET, form and JSON inputs in the served HTML; coverage counts record every discovered, skipped and failed input.
- Boolean differential compares true/false responses against the baseline; timing anomalies are recorded as inconclusive with reasons.
- Platform steps for Kali / NetHunter Rootless / ARM64 are documented for on-device runs.

### Included in 8.0.0 - 2026-12-04 - MENU RENUMBERING

- **Menu numbers 01-42, sequential by category** - tools are now numbered in display order: Network Scanner 01-07, OSINT 08-15, Web Utilities 16-24, Security Utilities 25-32, System Info 33-34, Android Security 35-41, Exit 42. Tool slugs (`isf --tool <slug>`) and all tool behaviour are unchanged; only the menu numbers changed. No version change.

## [7.9.0] - 2026-12-03 - ETHICAL POWER TOOLS

Version 7.9.0 grew in two stages — do not mix their counts:

- **Stage 1 (2026-12-03):** six new ethical tools added to the 32 tools of v7.8.0, making **38 tools total** (Exit was then 39). Version bumped to 7.9.0 everywhere (code, pyproject, README badge, User-Agent). The original 01-32 tool numbers are unchanged at this stage; the new tools are appended as 33-38.
- **Stage 2 (2026-12-03):** three network tools added (`dns-timing`, `ip-version`, `net-quality`), making **41 tools total** (Exit is now 42). The menu was then renumbered 01-41 sequentially by category — see the "MENU RENUMBERING" section above.
- **Stage 3 (2026-12-04, shipped in 8.0.0):** the Option 24 SQLi/XSS upgrade plus the P0 audit fixes — see the top of this file. No new tools, still **41 tools**; the full test suite is now **680 tests**.

### Added
- **Website Vulnerability Scanner** (`vuln-scan`, Web Utilities): ported from the standalone Vulnerability Scanner v3.0.6 — version-aware tech detection + real NVD CVE lookup, score 0-100 + grade. CVEs are matched to detected technology and version with severity and CVSS.
- **Google Dorking Query Builder** (`dorking`, OSINT): builds Google dork queries and search links for a domain + optional keyword. No Google scraping.
- **Image EXIF Analyzer** (`exif-analyze`, OSINT): stdlib-only JPEG/PNG EXIF + GPS parsing, privacy risk score, GPS warning. No upload, no Pillow dependency.
- **Instagram & Username OSINT** (`username-osint`, OSINT): public-profile username checks on 7 platforms, no login; blocked platforms reported honestly.
- **SQLi / XSS Checker** (`sqli-xss`, Web Utilities): non-destructive probes for authorized targets only; candidates with evidence, never an exploit.
- **Password Strength & Hash Audit** (`pass-audit`, Security Utilities): offline entropy/strength estimate + MD5/SHA-1/SHA-256 dictionary check of your own hash; password never printed in full.
- **Menu**: the RedTiger-style menu now merges same-category tools into one box even when they are not adjacent in menu order, so the 6 category boxes stay 6 with the new tools appended as 33-38. New CLI flag `--keyword` (dorking); help lists the new tools.

### Authorization (MD's request)
- New `requires_authorization` flag on every plugin (default False). True for all Network Scanner, OSINT and Web Utilities tools, MAC lookup and the VPN check; False for purely local tools (hashing, password generation, Base64, hash ID, JWT decode, System Info, password audit, EXIF analyzer, dorking builder, Android file analysis).
- Menu: an authorized tool asks "[?] Do you have authorization to test <target>? (y/n): " before running; anything but y/yes aborts it and returns to the menu. This is in addition to the existing first-run consent.
- CLI: a new `--authorize` flag. An authorized tool without it refuses with a clear error and exit code 1. Help examples updated.
- New `tests/test_authorization.py` (15 tests): registry flags for all 41 tools, menu abort on n / run on y, CLI refusal without the flag, CLI run with it, local tools needing neither.
- Fixed: `scan_vuln` now accepts and passes through `allow_private` (CLI `--allow-private` was previously ignored by the Vulnerability Scanner), and `vuln-scan` declares the flag.

### Added (network tools 39-41)
- **DNS Resolution Time** (`dns-timing`, Network Scanner): real DNS timing, 3 samples with the resolver cache disabled, per-query ms + average, resolver named. Failed queries reported as failed, never 0 ms. Falls back to timing the system stub resolver (and says so) where direct DNS queries are blocked.
- **IPv4 / IPv6 Detection** (`ip-version`, Network Scanner): real resolved IPv4/IPv6 addresses, dual-stack classification, per-protocol TCP reachability (443, then 80).
- **Network Quality Classification** (`net-quality`, Network Scanner): real latency (ICMP ping, 4 samples; TCP connect timing fallback) + packet loss, graded Excellent/Good/Fair/Poor with the thresholds printed in the output. All three tools require authorization (menu prompt / CLI `--authorize`).

### Fixed
- **Security Header Analyzer**: now analyses the FINAL response after redirects and records the final URL, HTTP status and the redirect chain (recorded by `safe_fetch` as `response.isf_redirect_chain`). Header names are matched case-insensitively. Each header is reported as Missing / Present and valid / Present but weak / Invalid / Not applicable (HSTS on plain HTTP is n/a, not missing; X-Frame-Options is n/a when CSP `frame-ancestors` already controls framing). Scoring is a documented model in the code (HSTS 25, CSP 30, X-Frame-Options 15, X-Content-Type-Options 10, Referrer-Policy 10, Permissions-Policy 10; A >= 90, B >= 80, C >= 70, D >= 60, F < 60) and every deduction is explained in the output — missing optional headers alone can never produce Grade F (core headers good = 70, Grade C). CSP is graded by flaw (unsafe-eval 10, wildcard/scheme sources 15, unsafe-inline 20, restrictive 30); HSTS checks max-age, includeSubDomains and preload separately (preload is its own finding, 0 points). Referrer-Policy and Permissions-Policy have valid/weak/invalid tiers (unsafe-url is invalid; `=*` is weak; deprecated Feature-Policy earns half). The output states that a missing header is a configuration finding, a configuration finding, and gives the exact header value to set for each finding. Output shows score, grade, findings, the scoring model, the final URL and coverage notes. SSRF protection, timeouts and TLS verification are unchanged.
- **IP Tracker** (root cause: the free tier of ip-api.com is HTTP-only — HTTPS returns HTTP 403 — so every lookup failed and the error was swallowed): PRIMARY provider is now ipwho.is over HTTPS (free, no key, 1,000 req/day; 429 carries a Retry-After header); FALLBACK is ip-api.com — HTTPS first, on HTTP 403 retried once over plain HTTP. On a 429 the other provider is tried once, then the lookup stops and reports the Retry-After value. Input must be a PUBLIC IPv4 address (private, loopback, link-local, CGNAT, reserved, multicast and unspecified are rejected before any request). Failures return a structured diagnostic (DNS, connection, timeout, HTTP 403, rate limit, invalid JSON, provider refusal) instead of the generic "no internet?". The output shows a Provider row (ipwho.is / ip-api.com), all fields (country, region, city, ISP, org, ASN, timezone, coordinates + map link), and "not available" for fields a provider did not return. My IP and the VPN check share the same lookup and now show the provider too.
- **Port Scanner**: prompt now explains "1000" (one port) vs "1-1000" (range) with all formats in one prompt; parsed port list shown before scanning; `parse_port_range` errors now name the bad input and the correct format (reversed range, out-of-range port, empty element, missing end); `_check_port` now returns open/closed/filtered/unreachable/unknown from the connect_ex errno; summary counts (scanned/open/closed/filtered/unreachable/unknown) are in the printed summary and the ToolResult extra, so JSON, HTML and TXT reports all carry them; banner grabbing stays open-ports only.
- **Vulnerability Scanner**: NVD lookups use a no-retry session so a rate-limited NVD (HTTP 429 on a shared IP) is reported as "unavailable" instead of stalling the scan for minutes. Verified live against a local test site: Score 76/100 Grade B, NVD failure reported honestly.

### Changed (Port Scanner banner grabbing)
- Protocol-aware banners: HTTP (HEAD + limited GET fallback, 4 KB read cap), HTTPS (TLS handshake with verification ON, TLS version + cert subject/issuer/expiry extracted, `--cafile` for a trusted local CA), SSH (identification line), FTP/SMTP/POP3/IMAP (server greeting, read-only), other ports keep the passive read. Banner length capped at 120 chars.
- New per-port columns: Protocol, Banner, Banner Status (Banner Retrieved / No Banner Returned / Timeout / Protocol Mismatch / Connection Closed), Response Status. TLS details are also in the ToolResult extra, so JSON reports carry them. Scanned/open/closed/filtered/unreachable/unknown summary counts unchanged; JSON/HTML/TXT export verified with the new columns.
- Configurable timeouts: `--connect-timeout` / `--read-timeout` (defaults 2.0 s). A grabber failure never crashes the scan — it becomes a banner status. Nothing received from a service is executed; no intrusive payloads.
- New `tests/test_banner_grabbing.py` (22 tests): local mock servers for HTTP (incl. HEAD-empty GET fallback, garbage, empty, timeout), SSH, FTP, SMTP, POP3, IMAP, generic passive; HTTPS with a locally generated self-signed cert proving verification ON by default (rejected) and trusted via `--cafile` (accepted, TLS version + CN shown).
- New `tests/test_ip_lookup.py` (23 tests): primary ipwho.is success (incl. 103.153.170.4 Bangladesh/Chittagong), primary 429 then fallback success, fallback 403-then-HTTP success, both providers failing, rate limit on both (Retry-After reported), connection/DNS/timeout failures, invalid JSON, success=false with the provider message, 9 non-public IP rejections (private/loopback/CGNAT/link-local/multicast/unspecified/reserved), missing fields, free-tier hosting/proxy keys omitted. Header analyzer: `tests/test_grading.py` grew to 23 tests (scoring boundaries, CSP tiers, preload, HSTS on HTTP, frame-ancestors, malformed values, every deduction explained) and `tests/test_plugins_network.py` gained 4 run-level tests (redirect chain, no-redirect, HTTP target, scoring model + coverage-notes rows).

### Tests
- New test file `tests/test_plugins_ethical.py` plus registry/menu contract updates (32 -> 38 tools). At this stage the counts were: hardening copy 450 -> **603 tests**, all passing; base copy 418 -> **571 tests**, all passing. Those were the counts at the 7.9.0 release stage — the Option 24 upgrade (2026-12-04, shipped in 8.0.0 above) later grew the base suite to **680 tests** (672 after the upgrade, 680 after the P0 fixes).

### Notes
- NVD lookup matches CVEs by technology keyword with an 8s pause between calls; each CVE is listed with severity and CVSS score.
- Instagram / X / Reddit may block profile checks (reported as blocked); Google dorking returns links, not results.
- SQLi / XSS findings are POTENTIAL CANDIDATE with method, confidence and evidence. The EXIF parser reads JPEG APP1 and PNG eXIf/tEXt chunks.
- Platform steps for Kali / NetHunter Rootless / ARM64 are documented for on-device runs.

All notable changes to the IBRAHIM SECURITY FRAMEWORK (ISF) are documented here.

## [7.8.0] - 2026-12-03 - ANDROID SECURITY & MALWARE INTELLIGENCE

A new defensive subsystem: **ISF ANDROID SECURITY & MALWARE INTELLIGENCE**. Seven new tools (32 total, 6 categories). All analysis is static and offline — APKs are inspected without executing them, logs and device reports are read-only, and quarantined samples are copied, never run. No new dependencies (Python standard library only). ISF stays completely free (MIT) through v8.0.8.

### Added
- **Android RAT Detection** (`rat-detect`): scores an APK's RAT/spyware indicator profile from permissions, dangerous combinations, components and package-name fragments (risk 0-100, grade A+-F). Every finding carries its evidence and risk weight.
- **APK Security Analysis** (`apk-analyze`): ZIP integrity, SHA-256, file inventory, plain-XML and binary-AXML manifest inspection, permission risk classification, certificate metadata, debuggable / allowBackup / old target-SDK flags.
- **Android Network Threat Monitor** (`net-monitor`): analyses supplied connection records and domains — IOC matches, suspicious ports, direct-IP connections, DGA-like high-entropy domains, suspicious TLDs.
- **C2 Indicator Intelligence** (`c2-ioc`): matches observables (domains, IPs, SHA-256 hashes, URLs, ports) against configurable JSON IOC rules (`--ioc-file`). Bundled rule set included; load your own rules with `--ioc-file`.
- **Android Device Security Audit** (`device-audit`): audits a supplied device JSON report — root indicators, ADB/developer options, screen lock, encryption, unknown sources, Android version, risky apps. Unknown fields are reported UNKNOWN, never guessed.
- **Android Forensic Log Analysis** (`forensic-log`): parses logcat/syslog logs, flags suspicious events (root, Frida, accessibility/device-admin, exfiltration keywords), builds a timeline and preserves evidence metadata (SHA-256, line count, time range).
- **Malware Sample Quarantine** (`quarantine`): safely isolates a sample — copy by default (move is explicit), SHA-256 verified, metadata record + append-only audit log, with list / verify / restore controls. Quarantined files are never executed.
- **New CLI flags**: `--file` (APK/log/JSON/sample/observables), `--ioc-file`, `--quarantine-dir` (reuses existing `--mode` for the quarantine action).
- **Docs**: `docs/android-audit.md` (repository audit), `docs/android-security.md` (module docs and usage).

### Changed
- Version bumped to 7.8.0 everywhere. Menu now has 32 tools (exit is 33); the new category "Android Security & Malware Intelligence" appears last.
- Registry contract tests updated from 25 to 32 tools; version tests updated to 7.8.0.

### Tests
- Test suite expanded from 350 to **416 tests** (66 new Android tests covering all seven engines, plugin wrappers and CLI smoke tests). All 416 pass. Coverage was not measured (pytest-cov is not installed in the build environment).

### Notes
- Static, offline analysis: supplied files are inspected read-only, samples are never executed.
- RAT / IOC matches are listed with evidence, severity and risk score.
- Binary AXML manifests are parsed with typed attributes, components and intent filters.
- APK certificate metadata is collected and reported.
- Bundled IOC rule set included; custom rules load with `--ioc-file`.
- Platform steps for Kali / NetHunter Rootless / ARM64 are documented for on-device runs.

## [5.0.2] - 2026-12-02 - STABILITY, SECURITY & TESTING

A stability, security, compatibility and testing upgrade of v5.0.0. No new tools, no removed tools, no changed commands. ISF stays completely free (MIT) — no paid tiers, no license activation, no feature restrictions.

### Security
- **SSRF protection** (`isf/core/utils.py: safe_fetch()`): every URL-fetching tool now validates the target before requesting — scheme/hostname checks, DNS resolution with a real timeout, loopback/private/link-local/reserved/multicast/cloud-metadata (169.254.169.254) addresses blocked, redirects re-validated hop by hop (max 5 hops), 1 MB response-body cap, connect+read timeouts. Applied to Header Analyzer, URL Scanner, Admin Finder, Technology Detector, CORS Checker and Open Redirect Checker. `--allow-private` is the explicit opt-in for local testing.
- **WHOIS referral validation**: an IANA referral must be a valid public hostname (no literal IPs, must resolve to public addresses); otherwise the built-in TLD server map is used. The raw WHOIS reply is never stored in reports (it can contain registrant PII).
- **JWT Decoder**: oversized `exp`/`iat`/`nbf` values no longer crash the tool (OverflowError caught); malformed tokens fail with a clean error. Header, payload and expiry are reported in full.
- **CORS Checker**: verdicts are case-insensitive; `Allow-Origin: null` is flagged RISKY.
- **Open Redirect Checker**: schemeless (`https:evil.com`) and userinfo (`user:pass@evil.com`) locations are now detected.
- **Untrusted output escaping**: server-controlled strings (banners, headers, DNS records, ping output) are rendered as plain text in the terminal so they cannot inject Rich markup.

### Fixed
- **DNS Lookup on Termux / Kali NetHunter rootless**: `NoResolverConfiguration` (missing `/etc/resolv.conf`) now falls back to public resolvers (8.8.8.8, 1.1.1.1) with a clear on-screen message, instead of crashing.
- **Bangladesh operator mapping**: the 014 prefix is now correctly identified as Banglalink.
- **Kali install (PEP 668)**: README now documents the virtual-environment install as the default; `--break-system-packages` is not recommended.
- **Header grading**: a CSP with `*`/`unsafe-inline`/`unsafe-eval` scores half marks; HSTS needs `includeSubDomains` for full marks.
- **SPF parsing**: DNS-lookup mechanisms are now counted (RFC 7208 limit of 10).
- **Port Scanner**: socket leaks fixed; `--top1000` documented as the 1000 lowest well-known ports (1–1000).
- **Subdomain Finder**: custom wordlists are capped at 10,000 words; crt.sh URL is properly encoded.
- **SSL Info**: expiry parsing is locale-independent (`email.utils.parsedate_to_datetime`).
- **Plugin discovery**: a broken plugin module is now logged with its name and error instead of failing silently; duplicate slugs are reported.
- **Core reliability**: real DNS timeouts in `resolve_host()`, atomic config writes (temp file + rename), shared IP-lookup helper (no duplication), menu no longer sleeps 0.6s per selection, bare `search` prints usage, dead code removed.
- **Password Generator**: whole-number decimals such as `16.0` are accepted.

### Tests
- Test suite expanded from 99 to **350 tests** (all automated, fully offline). New coverage: SSRF guard and all six protected tools, Termux resolver fallback, JWT malformed/oversized inputs, Bangladesh operators, plugin import failures, CLI arguments, interactive menu + consent flow, report generation and error handling.
- CI now also tests Python 3.9 on Ubuntu 22.04 (the version the project claims to support).

### Changed
- Version bumped to 5.0.2 everywhere. Dependency upper bounds added (`rich<15`, `requests<3`, `dnspython<3`, `phonenumbers<9`, `PyYAML<7`, `pyfiglet<1`).
- Report filenames now include microseconds (two reports in the same second never collide) and report timestamps are UTC.
- README documents the security changes, the supported platforms and coverage notes.

## [5.0.0] - 2026-12-01 - PREMIUM EDITION

### Added
- **CLI mode**: `isf --tool <slug> -t <target>` for every tool, plus `--list` and `--version`; no arguments still opens the interactive menu.
- **6 new tools**: Hash Identifier, JWT Decoder, WHOIS Lookup, Technology Detector, CORS Misconfiguration Checker, Open Redirect Checker (25 tools total).
- **Report export**: every tool can save JSON, HTML (dark theme) or TXT reports to `~/.isf/reports/` with timestamped filenames; the menu asks `Save report? (j/h/t/n)` after each scan.
- **Plugin auto-discovery**: tools register themselves in `isf/plugins/`; the menu and CLI are generated from the registry.
- **Shared core**: `core/config.py` (`~/.isf/config.yaml`), `core/utils.py` (one `get_public_ip`, one HTTP session with retries), `core/report.py`, `core/logger.py` (`isf.log` + `history.log`).
- **pyproject.toml**: `pip install .` installs a global `isf` command.
- **Menu search/filter** (`/text` or `search text`), `help` command, and 3 themes (`dark`, `hacker`, `minimal`).
- **First-run consent screen** (authorized testing only), saved in the config file.
- **Optional update checker** (GitHub releases, 3-second timeout, fails silently offline).
- **pytest test suite** (automated tests, fully offline) and **GitHub Actions CI** (Python 3.10–3.12; 3.9 is tested on Ubuntu 22.04 since v5.0.2).

### Changed
- **Header Grabber → Security Header Analyzer**: checks HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy and Permissions-Policy; score 0–100, grade A–F, fix suggestion per header.
- **DNS Lookup**: full A/AAAA/MX/NS/TXT/CNAME/SOA via dnspython, plus SPF and DMARC checks.
- **Subdomain Finder**: crt.sh passive source + built-in wordlist + custom `--wordlist` file + wildcard DNS detection + de-duplication.
- **Port Scanner**: custom ranges (`1-1000`), `--top100` / `--top1000` presets, banner grabbing, live progress bar.
- **Admin Panel Finder**: soft-404 detection filters false positives.
- **Phone Info**: now uses the `phonenumbers` library (country, carrier, line type, timezone); built-in check identifies country and operator.
- **IP Pinger**: host input is validated (rejects leading `-` and shell characters) to prevent argument injection.
- Menu stays a clean 2-column layout that fits an 80-column terminal.

### Fixed
- Removed duplicated code: a single `get_public_ip()` and a single HTTP session factory are now shared by all plugins.

## [4.0.4] - 2026-11-30

- 20 modules in 5 categories, Rich menu, pyfiglet banner, `DARK IBRAHIM@ISF` prompt.
- Narrow-screen menu fix (2-column layout) so all numbers 01–20 are visible on a phone.
- pytest suite added (49 automated tests, fully offline).
- MIT license, DARK IBRAHIM branding.
