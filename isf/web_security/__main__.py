"""Run as: python -m isf_web_security [target] [options]"""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
