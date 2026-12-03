# ISF v7.8.0 — Repository Audit (Android Security & Malware Intelligence)

Audit date: 2026-12-03. Base: ISF v5.0.2 (350 tests, all passing before changes).

## Entry point
- `main.py` -> `isf.main:main`. `isf/__main__.py` also exposes it.
- `isf = "isf.main:main"` console script in `pyproject.toml`.

## Plugin architecture
- `isf/plugins/__init__.py`: auto-discovery via `pkgutil.iter_modules`
  over `isf/plugins/`. Every module declares a module-level `PLUGINS`
  list of `Plugin` dataclass objects (slug, name, category, description,
  run, cli_flags). No hardcoded menu anywhere else.
- `CATEGORY_ORDER` (5 categories) and `MENU_ORDER` (25 slugs) control
  menu order. `get_plugins()` sorts by (category, menu order).
- `ToolContext` (console, config, interactive, target, options) is the
  only interface a plugin needs. `ask()` / `require()` handle CLI vs
  menu input. `ToolResult` (tool, title, target, rows, summary, extra)
  is the structured output; `isf/core/report.py` renders JSON/HTML/TXT.

## Core
- `isf/core/config.py`: `~/.isf/config.yaml`, themes dark/hacker/minimal.
- `isf/core/report.py`: `ToolResult`, `save_report()`, timestamped files.
- `isf/core/logger.py`: `setup_logger()`, `log_run()`.
- `isf/core/utils.py`: `safe_fetch()` SSRF protection (public-IP only,
  redirect re-validation, 1 MB cap), `get_session()`, DNS helpers,
  `normalize_domain` / `normalize_url`, port lists.

## CLI
- `isf/main.py`: `build_parser()` (argparse), `--list`, `--version`,
  `--tool <slug> -t <target>` plus per-tool flags (`--ports`, `--hash`,
  `--token`, `--text`, `--mode`, `--length`, `--wordlist`, `--banner`,
  `--top100/--top1000`, `--allow-private`), `--json/--html/--txt`,
  `--no-update-check`. `validate_plugin_cli_flags()` checks every
  plugin's declared flags exist in the parser.
- First-run consent screen (`ensure_consent`); update checker (3 s,
  silent offline) against GitHub releases.

## Dependencies
- `requirements.txt`: rich, pyfiglet, requests, dnspython, phonenumbers,
  PyYAML. No new dependencies needed for the Android subsystem:
  stdlib `zipfile`, `xml`, `hashlib`, `json`, `re`, `ipaddress` only.

## Tests
- `tests/` (17 files, 448 tests): registry (32-tool contract),
  discovery, main/CLI, SSRF, parsers, per-plugin suites, config,
  report, validators. `tests/conftest.py`: `make_ctx()` builds a
  non-interactive `ToolContext`; `FakeResponse` for mocked fetches.

## Naming / standards
- English only inside the tool. Docstrings on every public function.
- Pure, unit-testable helpers + thin `run_*` wrappers returning
  `ToolResult` or `None` (see `isf/plugins/new_tools.py`).
- Errors are printed in red and return `None`; the menu/CLI never
  crash with a traceback.

## Compatibility
- Requires Python >= 3.9. Tested in this sandbox on Python 3.12.
- Kali / Termux / NetHunter Rootless / ARM64: NOT verified here —
  the user must verify on a real device. No platform-specific code
  was added; the new modules are pure Python + stdlib file handling.

## Integration plan (v7.8.0)
1. New package `isf/android/` with 7 independent modules
   (rat_detect, apk_analyze, net_monitor, c2_ioc, device_audit,
   forensic_log, quarantine) + `data/default_iocs.json`.
2. New plugin module `isf/plugins/android.py` wiring the 7 tools into
   the registry under category "Android Security & Malware Intelligence".
3. `CATEGORY_ORDER` + `MENU_ORDER` extended (32 tools total).
4. New CLI flags `--file`, `--ioc-file`, `--quarantine-dir` (reusing
   existing `--mode` for the quarantine action).
5. Update the 25-tool contract tests to the 32-tool contract and add
   `tests/test_plugins_android.py`.
6. README / CHANGELOG / docs update; ZIP the complete project.
