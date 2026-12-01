# Security Policy

## Authorized testing only

ISF is a defensive learning and authorized-testing toolkit. Use it **only on
systems you own or are explicitly authorized to test**. Unauthorized
scanning, probing or access is illegal in most countries. DARK IBRAHIM is
not responsible for any misuse.

## Reporting a vulnerability

If you find a security problem in ISF itself (for example a command-injection
or SSRF issue in one of the tools), please report it responsibly:

1. **Do not** open a public GitHub issue with exploit details.
2. Send a message to the author on Telegram: **https://t.me/Hunter_1B4H14**
   — describe the issue, the affected tool and the ISF version.
3. Give the author reasonable time to fix it before any public disclosure.

## What ISF does to stay safe

- The IP Pinger validates host input and rejects leading `-` and shell
  characters, so a target can never be turned into a shell argument.
- All network calls use timeouts and are wrapped in error handling; a failed
  request prints a friendly message instead of crashing the menu.
- No hardcoded secrets. ISF needs no API keys; any future optional key would
  come only from an environment variable, never from the code.
- The update checker only reads the public GitHub releases API and fails
  silently when offline.
- The JWT decoder only decodes tokens — it never verifies signatures and
  says so in its output. Never paste a production token into any tool.
