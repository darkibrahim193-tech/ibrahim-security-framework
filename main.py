#!/usr/bin/env python3
"""ISF v8.0.0 PREMIUM EDITION — run from the project folder.

Copyright (c) 2024-2026 DARK IBRAHIM.
Licensed under the DARK IBRAHIM Free Use License v1.0 (see LICENSE).
Free to use; do not sell or rebrand as your own work.

Usage:
    python3 main.py            # interactive menu
    python3 main.py --list     # list all tools
    python3 main.py --version  # show version

After ``pip install .`` the global ``isf`` command is available instead.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from isf.main import main

if __name__ == "__main__":
    raise SystemExit(main())
