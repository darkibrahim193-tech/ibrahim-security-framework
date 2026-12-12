"""ISF logging and run history.

* ``~/.isf/isf.log`` — debug/info log of the session.
* ``~/.isf/history.log`` — one line per tool run (timestamp, tool, target).

Both writers are defensive: if the log directory is not writable,
logging silently does nothing instead of crashing ISF.
"""

from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

from isf.core.config import get_config_dir
from isf.core.evidence import redact_text


def setup_logger(name: str = "isf") -> logging.Logger:
    """Return a logger writing to ``~/.isf/isf.log``.

    Safe to call repeatedly; handlers are added only once. If the log
    file cannot be created, a NullHandler is used instead.
    """
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    logger.propagate = False
    try:
        from isf.core.secure_io import open_private_append

        log_path = get_config_dir() / "isf.log"
        # 0600, no symlink following (a planted isf.log symlink
        # must not redirect log writes to another file).
        handler = logging.StreamHandler(open_private_append(log_path))
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
        )
        logger.addHandler(handler)
    except (OSError, ValueError):
        logger.addHandler(logging.NullHandler())
    return logger


def log_run(tool: str, target: str = "", log_path: Optional[Path] = None) -> None:
    """Append one history line ``YYYY-MM-DD HH:MM:SS | tool | target``.

    Never raises.
    """
    try:
        path = log_path or (get_config_dir() / "history.log")
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        # Redact secrets in the target (query tokens, userinfo,
        # cookies) and strip CR/LF from both fields so a crafted
        # target cannot forge extra history lines.
        safe_tool = str(tool or "-").replace("\r", " ").replace("\n", " ")
        safe_target = redact_text(target or "-") \
            .replace("\r", " ").replace("\n", " ")
        from isf.core.secure_io import open_private_append

        with open_private_append(path) as handle:
            handle.write("{} | {} | {}\n".format(
                stamp, safe_tool, safe_target))
    except OSError:
        pass
