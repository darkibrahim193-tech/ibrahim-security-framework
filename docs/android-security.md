# ISF Android Security & Malware Intelligence (v7.9.0)

Defensive, static, offline analysis for Android security work.
Nothing in this subsystem executes code, contacts a device, or
opens a network connection. It analyses files you supply and
returns structured findings with a risk score (0–100, higher =
more suspicious), a grade (A+–F) and a verdict
(CLEAN / LOW / MEDIUM / HIGH / CRITICAL).

> **Authorized testing only.** Analyse only files, devices and
> systems you own or are authorized to test.

## Tools

| No. | Slug | Engine | Input |
|-----|------|--------|-------|
| 26 | `rat-detect` | Android RAT Detection | APK file (`--file`) |
| 27 | `apk-analyze` | APK Security Analysis | APK file (`--file`) |
| 28 | `net-monitor` | Android Network Threat Monitor | Connection file, domain or IP |
| 29 | `c2-ioc` | C2 Indicator Intelligence | Observable or observables file |
| 30 | `device-audit` | Android Device Security Audit | Device report JSON (`--file`) |
| 31 | `forensic-log` | Android Forensic Log Analysis | Log file (`--file`) |
| 32 | `quarantine` | Malware Sample Quarantine | Sample file (`--file`, `--mode`, `--quarantine-dir`) |

## Usage examples

```bash
# APK analysis + RAT detection (static, never executes the APK)
isf --tool apk-analyze --file sample.apk
isf --tool rat-detect --file sample.apk

# Network indicators from a connection list (one per line)
isf --tool net-monitor --file connections.txt
isf --tool net-monitor -t example.com:443

# IOC matching (default bundled rules, or your own feed)
isf --tool c2-ioc -t evil.example.com
isf --tool c2-ioc --file observables.txt --ioc-file my-iocs.json

# Device audit from a supplied JSON report
isf --tool device-audit --file device.json

# Forensic log analysis
isf --tool forensic-log --file logcat.txt

# Quarantine a sample (copy, SHA-256 verified, never executed)
isf --tool quarantine --file sample.apk --mode quarantine --quarantine-dir ./quarantine
isf --tool quarantine --mode list --quarantine-dir ./quarantine
isf --tool quarantine -t <stored-name> --mode verify --quarantine-dir ./quarantine
isf --tool quarantine -t <stored-name> --mode restore --file ./restored --quarantine-dir ./quarantine
```

## Module map

| Module | Purpose |
|--------|---------|
| `isf/android/rat_detect.py` | Permission/component/package RAT indicator scoring |
| `isf/android/apk_analyze.py` | APK ZIP integrity, SHA-256, manifest (plain XML / AXML string pool), permission classification, certificate metadata |
| `isf/android/net_monitor.py` | Connection parsing, domain checks, DGA entropy, suspicious ports |
| `isf/android/c2_ioc.py` | IOC rule loading/validation and observable matching |
| `isf/android/device_audit.py` | Device posture checks from a JSON report |
| `isf/android/forensic_log.py` | Log parsing, suspicious events, timeline, evidence metadata |
| `isf/android/quarantine.py` | Safe sample isolation, SHA-256 verification, restore controls, audit log |
| `isf/android/data/default_iocs.json` | Bundled default IOC rules (generic patterns + labelled examples) |
| `isf/plugins/android.py` | The 7 ISF plugins wiring the engines into the menu/CLI |

## IOC rules format

```json
{
  "domains": ["evil.example"],
  "ips": ["203.0.113.10"],
  "hashes": ["<64-hex sha256>"],
  "ports": [4444, 7777],
  "url_patterns": ["/gate\\.php"],
  "user_agents": ["AndroRAT"]
}
```

Invalid entries are dropped with a warning, never crash the load.

## Device report format

```json
{
  "rooted": false,
  "su_files": [],
  "root_apps": [],
  "build_tags": "release-keys",
  "adb_enabled": false,
  "developer_options": false,
  "screen_lock": true,
  "encryption": true,
  "unknown_sources": false,
  "api_level": 34,
  "installed_apps": [
    {"package": "com.example.app", "permissions": ["android.permission.INTERNET"]}
  ]
}
```

Fields you do not supply are reported UNKNOWN, never guessed.

## Limitations (honest)

- Static, offline analysis only — no live-device access.
- RAT / IOC matches are indicators, not proof of malware.
- Binary AXML manifests are analysed from the string pool only.
- APK certificate presence is not signature verification.
- Bundled IOC rules are examples/patterns, not a live threat feed.
- Kali / Termux / NetHunter Rootless / ARM64 were not verified in
  the build environment (Python 3.12 only) — verify on your device.

## What this subsystem will never do

No RAT payload generation, no spyware deployment, no keylogging,
no credential theft, no covert camera/microphone access, no
malicious persistence, no unauthorized command execution, no
malicious APK injection. Analysis only, on data you are
authorized to analyse.
