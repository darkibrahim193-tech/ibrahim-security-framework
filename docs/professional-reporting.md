# Professional Reporting (Phase 4, ISF v8.0.0)

One scan produces **JSON, HTML, TXT, PDF, SARIF and an evidence
bundle** from the same prepared finding list, so counts and
severities are identical in every format.

## Formats

| Format | Menu key | CLI flag | Contents |
|---|---|---|---|
| JSON | `j` | `--json` | Full structured result, enriched findings |
| HTML | `h` | `--html` | Dark-theme report with CVSS/CWE columns |
| TXT | `t` | `--txt` | Plain-text report with CVSS/CWE per finding |
| PDF | `p` | `--pdf` | Cover header, executive summary, findings table, per-finding detail, page numbers |
| SARIF | `s` | `--sarif` | SARIF 2.1.0 for CI / code-scanning tools |
| Evidence | `e` | `--evidence` | Redacted, SHA-256-indexed evidence bundle JSON |

Saving any report also saves the evidence bundle alongside it
(`<timestamp>_<tool>.evidence.json`) when the scan has findings.
Reports land in `~/.isf/reports/` unless `report_dir` is configured.

Example:

```bash
isf --tool vuln-scan -t example.com --advanced-web --authorize --pdf --sarif
```

## CVSS v3.1 scoring

`isf/core/cvss.py` implements the FIRST CVSS v3.1 base-score
formula (verified against published example vectors). Each finding
type has a curated default vector with a written rationale in
`isf/core/finding_catalog.py`; the finding carries:

```json
"cvss": {"version": "3.1", "vector": "CVSS:3.1/AV:N/...",
         "base_score": 7.7, "severity_band": "high"}
```

Honesty rules:

- Vectors are chosen per severity variant so the CVSS band matches
  the finding severity. If no variant matches (informational
  results, patch-age, critical device-integrity failure), `cvss`
  is `null` with a `cvss_note` explaining why — never a score that
  contradicts the stated severity.
- Unmapped finding types get `cvss: null` and `cwe: null`. Nothing
  is guessed.
- CVE candidates carry the NVD-published score when available
  (`"source": "NVD"`, vector `null`); applicability stays a
  potential candidate until verified against the vendor advisory.

## CWE mapping

Every catalogued finding type maps to a CWE id + name +
`https://cwe.mitre.org/data/definitions/<id>.html` reference,
covering web/API, header configuration, Android manifest/APK and
own-device ADB findings. A CWE set explicitly by the producing
tool wins over the catalog.

## SARIF 2.1.0

One rule per finding type (`ISF-<TYPE>`) with CWE/CVSS properties
(including `security-severity` for code-scanning UIs), one result
per finding with level mapped from severity
(critical/high → `error`, medium → `warning`, low/info → `note`),
locations from the finding endpoint or scan target, and
`partialFingerprints.isfFindingHash` for stable deduplication.
Potential candidates are labelled in the message and properties.

## PDF report

Stdlib-only PDF writer (`isf/core/pdf_report.py`) — no new
dependency, runs on NetHunter/phone as-is. A4, cover header
(ISF, target, date, author DARK IBRAHIM), executive summary with
severity counts, findings table (severity / title / CVSS / CWE),
per-finding detail with evidence summary and remediation, and
page-number footers. Long evidence is wrapped and truncated with
a pointer to the evidence bundle.

## Evidence management

`isf/core/evidence.py` redacts credential material before anything
is saved — Authorization/Cookie/API-key headers, `key=value`
secrets, Bearer tokens, JWTs, URL userinfo passwords, secret query
parameters and device-serial assignments — then SHA-256 hashes the
stored (redacted) evidence, timestamps it, records its source
(tool, target, finding type, title) and indexes identical evidence
once with every referencing finding position. Account headers from
IDOR checks and full device serials never reach a saved report.

## Candidate labelling

Potential candidates stay labelled as candidates in every format:
JSON/HTML/TXT status, PDF table marker + detail heading, and
SARIF message + `candidate` property.
