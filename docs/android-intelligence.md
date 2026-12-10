# Android Intelligence (Phase 3, ISF v8.0.0)

Phase 3 deepens the existing Android tools; everything below lives
inside `device-audit` and `apk-analyze` and added no new tool number
(the menu is now 01-60 + Exit 61, with tools 42-51 from the Advanced
Web Security pack).

## ADB audit — your own device, read-only

```bash
isf --tool device-audit --adb --authorize
isf --tool device-audit --adb --adb-serial <serial> --authorize
isf --tool device-audit --adb --adb-tcp 192.168.1.50:5555 --authorize
```

In the menu, `device-audit` offers the JSON report or the ADB audit;
the ADB path asks for explicit ownership confirmation and, when
several devices are attached, makes you pick your serial. In CLI
mode `--authorize` is that confirmation. Without confirmation, zero
ADB commands run.

Hard limits, enforced in `isf/android/adb_audit.py`:

- Fixed read-only queries only: `getprop`, `settings get`,
  `cmd locksettings get-disabled`, and `pm list packages` (counted;
  package names are never stored). No install/uninstall, no file
  transfer, no data extraction, no arbitrary shell.
- Devices come from `adb devices`. A network target must be a
  private/LAN IP address you supply — public addresses and
  hostnames are refused before any command runs.
- Missing `adb` binary or no attached device is reported plainly
  as unavailable; results are never invented.
- Argument-list subprocess calls (no shell), 10-second timeouts,
  capped output. The device serial is masked to its last 4
  characters in every result and saved report.

Checks: verified boot state, bootloader lock, security patch age,
ADB-over-TCP exposure, wireless/USB debugging, developer options,
debuggable/test-keys build signals, screen lock, storage
encryption, unknown-source installs, installed package count.
Findings carry severity, confidence, evidence and remediation in
the unified schema.

## APK signature deepening

`apk-analyze` signer reporting now includes, per signer: subject,
issuer, serial, validity window with expired / not-yet-valid flags,
certificate signature algorithm, public-key algorithm and key size,
SHA-256 fingerprint, self-signed signal, and detection of the
well-known Android debug certificate (flagged as a configuration
finding — debug builds must not ship to users). Weak certificate
signature algorithms (MD5/SHA1 family) and sub-2048-bit RSA signer
keys are flagged. Multiple signers are counted and listed, extra
certificates are reported as the signer chain, and v3
proof-of-rotation signer history (previous signers after a key
rotation) is parsed from the signed additional attribute and
listed. Verdicts are unchanged and exact: VERIFIED only when every
present scheme's digests and signatures check out, FAILED on
tampering, UNSIGNED when no scheme is present. Static analysis
only — scanned files are never executed.

## Deeper manifest analysis

Both plain-XML and binary (AXML) manifests now yield, in
`manifest_deep`:

- Exported component inventory (activity / service / receiver /
  provider) with the permission guarding each one; exported
  components without permission protection are configuration
  findings (providers weighted highest).
- Intent-filter `<data>` patterns and browsable deep links
  (scheme/host/path, `autoVerify` state); cleartext-HTTP and
  unverified custom-scheme browsable links are flagged for input
  validation review.
- Provider authorities, read/write permissions and
  `grantUriPermissions` signals.
- Application flags: debuggable, allowBackup,
  usesCleartextTraffic, networkSecurityConfig presence,
  requestLegacyExternalStorage, extractNativeLibs, testOnly.
- Dangerous permission combinations (accessibility + overlay,
  SMS + internet, device-admin, install-packages + internet,
  background location + internet, and similar) reported as
  potential candidates with confidence — a combination is a review
  signal, never proof of malware by itself.
- Device-admin and accessibility-service component declarations
  from meta-data.

Only test files, devices and systems you own or are authorized to
test.
