"""ISF Android Security & Malware Intelligence subsystem (v8.0.0).

Defensive-only analysis helpers. Nothing in this package executes
or installs code: modules analyse files or data the user supplies
(an APK, a log file, a connection list, a device report) and return
structured findings. The single exception is adb_audit, which runs
fixed read-only queries on the user's own device after explicit
ownership confirmation.

Shared helpers live here; each of the seven engines is an
independent module under this package.
"""

from __future__ import annotations

import re
from pathlib import Path

__version__ = "8.0.0"

# ---------------------------------------------------------------------------
# Resource limits (hardening, 2026-12-03 audit).
#
# Every Android engine reads files the user supplies. A hostile or
# accidentally huge file must never exhaust memory or disk time, so
# each loader enforces a size cap *before* reading the file, and
# refuses anything larger with a clear ValueError instead of
# silently truncating it.
# ---------------------------------------------------------------------------

#: Largest device-report / observables JSON file accepted (10 MB).
MAX_JSON_FILE_BYTES = 10 * 1024 * 1024

#: Largest connections file accepted (50 MB).
MAX_CONNECTIONS_FILE_BYTES = 50 * 1024 * 1024

#: Largest IOC rules file accepted (1 MB).
MAX_RULES_FILE_BYTES = 1 * 1024 * 1024

#: Largest log file accepted for forensic analysis (100 MB).
MAX_LOG_FILE_BYTES = 100 * 1024 * 1024

#: Largest single observable value accepted for IOC matching.
MAX_OBSERVABLE_LENGTH = 4096

#: Largest number of observables matched in one run.
MAX_OBSERVABLES = 100_000

_STORED_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def read_text_capped(path: str | Path, max_bytes: int, errors: str = "strict") -> str:
    """Read a text file, refusing it when it exceeds ``max_bytes``.

    The size is checked with ``stat()`` before any content is read,
    so a multi-gigabyte file cannot exhaust memory. Raises
    FileNotFoundError / ValueError for missing, non-file or
    over-limit input.
    """
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError("File not found: {}".format(path))
    if not file_path.is_file():
        raise ValueError("Path is not a file: {}".format(path))
    size = file_path.stat().st_size
    if size > max_bytes:
        raise ValueError(
            "File {} is {} bytes, over the {}-byte limit.".format(
                file_path.name, size, max_bytes
            )
        )
    return file_path.read_text(encoding="utf-8", errors=errors)


def is_safe_stored_name(name: object) -> bool:
    """Return True only for a plain file name that cannot escape a directory.

    A quarantine stored name must be a single path component: no
    separators, no ``..``, no leading dot, no drive/UNC prefix.
    Anything else is rejected so a crafted stored name can never
    make quarantine verify/restore/list touch files outside the
    quarantine directory (path traversal).
    """
    if not isinstance(name, str) or not name:
        return False
    if ".." in name or "/" in name or "\\" in name or ":" in name:
        return False
    return bool(_STORED_NAME_RE.match(name))


INCONCLUSIVE = "INCONCLUSIVE"


def parse_bool_strict(value: object) -> bool | None:
    """Parse a boolean strictly; unrecognised values return None.

    The string ``"false"`` (and ``"0"``/``"no"``/``"off"``) is
    False, never truthy-by-non-emptiness.  Only real booleans,
    0/1 integers and the recognised strings decide; anything else
    is unknown (None) so callers report UNKNOWN/INCONCLUSIVE
    instead of guessing a verdict.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("true", "1", "yes", "on"):
            return True
        if text in ("false", "0", "no", "off"):
            return False
    return None


def grade_risk(score: int) -> str:
    """Map a 0-100 risk score (higher = more suspicious) to a grade.

    0-9 A+ (clean), 10-29 A, 30-49 B, 50-69 C, 70-89 D, 90-100 F.
    """
    score = max(0, min(100, int(score)))
    if score < 10:
        return "A+"
    if score < 30:
        return "A"
    if score < 50:
        return "B"
    if score < 70:
        return "C"
    if score < 90:
        return "D"
    return "F"


def verdict_for_score(score: int) -> str:
    """Map a 0-100 risk score to a plain-language verdict."""
    score = max(0, min(100, int(score)))
    if score < 10:
        return "CLEAN"
    if score < 30:
        return "LOW RISK"
    if score < 50:
        return "MEDIUM RISK"
    if score < 70:
        return "HIGH RISK"
    return "CRITICAL"
