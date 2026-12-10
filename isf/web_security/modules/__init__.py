"""Module registry for the ISF Advanced Web Security pack."""

import importlib
from collections import OrderedDict

# name -> (title, module_path), in display/scan order.
MODULES = OrderedDict([
    ("sqli", ("SQL Injection", "sqli")),
    ("xss", ("Cross-Site Scripting (XSS)", "xss")),
    ("csrf", ("Cross-Site Request Forgery (CSRF)",
              "csrf")),
    ("idor", ("Insecure Direct Object Reference (IDOR)",
              "idor")),
    ("ssrf", ("Server-Side Request Forgery (SSRF)",
              "ssrf")),
    ("ssti", ("Server-Side Template Injection (SSTI)",
              "ssti")),
    ("traversal", ("Path Traversal",
                   "traversal")),
    ("smuggling", ("HTTP Request Smuggling (Configuration Analysis)",
                   "smuggling")),
    ("misconfig", ("Security Misconfiguration",
                   "misconfig")),
    ("api", ("API Security", "api_security")),
])

ALL_MODULES = list(MODULES.keys())


def load_module(name):
    """Import and return the module registered under ``name``."""
    if name not in MODULES:
        raise KeyError("Unknown module: %s" % name)
    _title, module_path = MODULES[name]
    return importlib.import_module('.' + module_path, __package__)
