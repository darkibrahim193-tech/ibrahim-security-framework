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
   `get_public_ip`, `validate_host`, `parse_port_range`) — do not
   re-implement them.
5. Wrap every network call in `try/except` and print a friendly message.
   A tool must never crash the menu.

## Code rules

- Python 3.9+ compatible, type hints on public functions, docstrings
  everywhere, no placeholders or TODOs.
- Pure logic (validators, graders, parsers) must go in testable functions
  and get a pytest test in `tests/` — all tests are mocked, no live
  network calls.
- Only these libraries: `rich`, `pyfiglet`, `requests`, `dnspython`,
  `phonenumbers`, `PyYAML` (plus the standard library).
- Keep the DARK IBRAHIM branding and the authorized-testing-only
  disclaimer. No hardcoded secrets.

## Running the tests

```bash
pip install pytest
python3 -m pytest tests/ -v
```

## Reporting bugs

Open a GitHub issue at https://github.com/darkibrahim193-tech
with the ISF version, the tool name, and the exact error message.
