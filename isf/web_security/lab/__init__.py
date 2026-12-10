"""Local vulnerable lab for the ISF Advanced Web Security pack.

Binds to 127.0.0.1 only. For authorized testing of the scanner itself.
"""

from .vuln_lab import make_server

__all__ = ["make_server"]
