#!/usr/bin/env python3
"""ISF v5.0.2 PREMIUM EDITION — run from the project folder.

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
