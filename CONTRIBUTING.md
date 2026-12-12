# Contributing to ISF

Thank you for wanting to help improve the IBRAHIM SECURITY FRAMEWORK!

## How to add a new tool

ISF discovers plugins automatically — you do not need to touch the menu.

1. Open `isf/plugins/` and add your tool to the module that matches its
   category (or create a new module file).
2. Write a run function with this signature:

```python
def run_my_tool(ctx: ToolContext) -> Optional[ToolResult]:
    """Short description of the tool."""
    ...
    return ToolResult("my-tool", "My Tool", target, rows, "Summary text.")
```

3. Register it in that module's `PLUGINS` list:

```python
Plugin("my-tool", "My Tool", "Web Utilities",
       "One-line description.", run_my_tool, ["-t/--target"]),
```

4. Use the shared helpers from `isf/core/utils.py` (`get_session`,
   `get_public_ip`, `validate_host`, `parse_port_range`, `safe_fetch`) — do not
   re-implement them. **Any tool that fetches a user-supplied URL must use
   `safe_fetch()`** — never `requests.get()` directly on user input.
5. Wrap every network call in `try/except` and print a friendly message.
   A tool must never crash the menu.

## Code rules

- Python 3.9+ compatible, type hints on public functions, docstrings
  everywhere, no placeholders or TODOs.
- Pure logic (validators, graders, parsers) must go in testable functions
  and get a pytest test in `tests/` — all tests use mocked network calls,
  no live network access.
- If your tool declares CLI flags in its `Plugin` entry, make sure the
  argument parser in `isf/main.py` defines them (`validate_plugin_cli_flags`
  checks this and warns on drift).
- Only these libraries: `rich`, `pyfiglet`, `requests`, `dnspython`
  (core), plus optional `phonenumbers` / `PyYAML` with built-in
  fallbacks (plus the standard library).
- Keep the DARK IBRAHIM branding and the authorized-testing-only
  disclaimer. No hardcoded secrets.

## Running the tests

Use a virtual environment (modern Kali/Debian refuse a bare
`pip install` — PEP 668):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
python3 -m pytest tests/ -v
```

## License

ISF is free to use under the
[DARK IBRAHIM Free Use License v1.0](LICENSE) (see also
[NOTICE.md](NOTICE.md)). By submitting a contribution, you agree it
is provided under that license and may be distributed as part of ISF
with credit to you as a contributor. Do not sell ISF or rebrand it
as your own work, and keep the DARK IBRAHIM copyright and branding.

## Reporting bugs

Open a GitHub issue at https://github.com/darkibrahim193-tech/ibrahim-security-framework/issues
with the ISF version, the tool name, and the exact error message.
