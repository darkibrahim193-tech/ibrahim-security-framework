"""Private, symlink-safe file writes for ISF state and reports.

Reports, logs and config can contain target details, so they are
written owner-only: directories ISF creates are 0700, files are
0600, and a pre-planted symlink at the destination is never
followed (``O_NOFOLLOW`` where the platform supports it, plus
``O_EXCL`` for new report files). This mirrors the quarantine
module's storage rules.
"""

from __future__ import annotations

import os
from pathlib import Path

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def ensure_private_dir(path: Path) -> Path:
    """Create ``path`` (and parents) owner-only where possible.

    A directory ISF creates gets mode 0700. An existing directory
    is left as the user configured it, except that its mode is
    tightened to 0700 when it is an ISF-owned ``.isf`` directory.
    """
    path = Path(path)
    existed = path.is_dir()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not existed or path.name == ".isf" or path.parent.name == ".isf":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    return path


def open_private_append(path: Path):
    """Open ``path`` for appending, 0600, without following symlinks.

    Raises OSError when the destination is a symlink or cannot be
    opened; callers that must never crash catch it.
    """
    path = Path(path)
    ensure_private_dir(path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except (AttributeError, OSError):
        pass
    return os.fdopen(fd, "a", encoding="utf-8")


def write_private_file(path: Path, data) -> Path:
    """Write a new 0600 file without following a planted symlink.

    The file must not already exist (``O_EXCL``): a pre-planted
    file or symlink at the destination raises ``FileExistsError``
    instead of being overwritten or followed. ``data`` may be str
    or bytes.
    """
    path = Path(path)
    ensure_private_dir(path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except (AttributeError, OSError):
        pass
    payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    with os.fdopen(fd, "wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    return path
