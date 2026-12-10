"""Malware Sample Quarantine Manager (defensive, never executes).

Isolates a suspicious file by *copying* it into a quarantine
directory, verifying the copy with SHA-256, and writing a metadata
record + an audit-log entry. The original file is left untouched
unless the analyst explicitly asks for a move. Quarantined files
are never executed, opened, or scanned in place — they are stored
for later analysis in a controlled environment.

Restore copies a file back only when its recorded SHA-256 still
matches, and only into a destination the analyst names. Path
traversal, absolute destinations outside the chosen directory and
symlinks are all rejected.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from isf.android import is_safe_stored_name

logger = logging.getLogger("isf")

MAX_SAMPLE_SIZE = 500 * 1024 * 1024  # 500 MB sanity cap


def _quarantine_dir(path: str | Path) -> Path:
    """Return the quarantine directory, refusing symlinked ones.

    A quarantine directory that is a symlink could point anywhere
    on disk; refusing it keeps quarantined samples inside a real
    directory the analyst chose.
    """
    qdir = Path(path)
    if qdir.is_symlink():
        raise ValueError("Refusing a symlinked quarantine directory: {}".format(path))
    return qdir


def _stored_path(qdir: Path, stored_name: str) -> Path:
    """Return the path of a stored sample, after traversal validation.

    Raises ValueError for any stored name that is not a single safe
    file name (see ``is_safe_stored_name``) — a crafted name such as
    ``../../etc/passwd`` must never escape the quarantine directory.
    """
    if not is_safe_stored_name(stored_name):
        raise ValueError("Unsafe quarantine stored name: {!r}".format(stored_name))
    return qdir / stored_name


def _meta_path(qdir: Path, stored_name: str) -> Path:
    """Return the metadata path for a stored sample (validated name)."""
    _validate_stored_name(stored_name)
    return qdir / (stored_name + ".json")


def _validate_stored_name(stored_name: str) -> None:
    """Raise ValueError unless ``stored_name`` is a safe file name."""
    if not is_safe_stored_name(stored_name):
        raise ValueError("Unsafe quarantine stored name: {!r}".format(stored_name))


def sha256_file(path: Path) -> str:
    """SHA-256 hex digest of a file (streamed)."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


MAX_META_BYTES = 1024 * 1024


def _read_meta(meta_path: Path) -> dict[str, Any]:
    """Read one quarantine metadata record, size-capped."""
    if meta_path.stat().st_size > MAX_META_BYTES:
        raise ValueError(
            "Quarantine metadata exceeds the 1 MB limit: {}".format(meta_path))
    data = json.loads(meta_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Quarantine metadata is not a JSON object")
    return data


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _safe_name(name: str) -> str:
    """Sanitise a file name for the quarantine directory."""
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name)
    return cleaned or "sample"


def _audit_log(quarantine_dir: Path, entry: dict[str, Any]) -> None:
    """Append one JSON audit entry (append-only, never rewrites history)."""
    log_path = quarantine_dir / "quarantine.log"
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


def quarantine_file(
    source: str | Path,
    quarantine_dir: str | Path,
    move: bool = False,
) -> dict[str, Any]:
    """Copy (or move, if ``move=True``) a file into quarantine.

    Returns the quarantine record: original path/name, stored name,
    SHA-256, size, timestamp and metadata path. The copy is verified
    by re-hashing it. Raises FileNotFoundError / ValueError for bad
    input. The file is never executed.
    """
    src = Path(source)
    if not src.exists():
        raise FileNotFoundError("Sample not found: {}".format(source))
    if src.is_symlink():
        raise ValueError("Refusing to quarantine a symlink: {}".format(source))
    if not src.is_file():
        raise ValueError("Sample path is not a file: {}".format(source))
    size = src.stat().st_size
    if size > MAX_SAMPLE_SIZE:
        raise ValueError("Sample exceeds the 500 MB limit: {}".format(source))
    qdir = _quarantine_dir(quarantine_dir)
    qdir.mkdir(parents=True, exist_ok=True)
    if not qdir.is_dir():
        raise ValueError("Quarantine path is not a directory: {}".format(quarantine_dir))

    digest = sha256_file(src)
    stored_name = "{}_{}".format(digest[:12], _safe_name(src.name))
    dest = qdir / stored_name
    if dest.exists():
        raise ValueError("Sample already quarantined as: {}".format(stored_name))
    if move:
        shutil.move(str(src), str(dest))
    else:
        shutil.copyfile(str(src), str(dest))
    if sha256_file(dest) != digest:
        dest.unlink(missing_ok=True)
        raise ValueError("Quarantine copy failed SHA-256 verification: {}".format(src.name))
    record = {
        "original_path": str(src),
        "original_name": src.name,
        "stored_name": stored_name,
        "sha256": digest,
        "size_bytes": size,
        "quarantined_at": _utc_stamp(),
        "moved": bool(move),
    }
    meta_path = qdir / (stored_name + ".json")
    meta_path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    _audit_log(qdir, {"action": "quarantine", **record})
    logger.info("Quarantined %s as %s (sha256 %s)", src.name, stored_name, digest[:12])
    return record


def list_quarantine(quarantine_dir: str | Path) -> list[dict[str, Any]]:
    """List quarantine records (metadata files) in a directory."""
    qdir = _quarantine_dir(quarantine_dir)
    if not qdir.exists():
        return []
    if not qdir.is_dir():
        raise ValueError("Quarantine path is not a directory: {}".format(quarantine_dir))
    records: list[dict[str, Any]] = []
    for meta in sorted(qdir.glob("*.json")):
        if meta.is_symlink():
            continue
        try:
            data = _read_meta(meta)
        except (json.JSONDecodeError, OSError, ValueError):
            continue
        if isinstance(data, dict) and "sha256" in data and "stored_name" in data:
            # A metadata file is analyst-controlled data: a crafted
            # stored_name must never turn the presence check into a
            # probe of an arbitrary path, so unsafe names are skipped.
            if not is_safe_stored_name(data["stored_name"]):
                continue
            stored = qdir / str(data["stored_name"])
            data = dict(data)
            data["present"] = stored.exists() and not stored.is_symlink()
            records.append(data)
    return records


def verify_quarantine(quarantine_dir: str | Path, stored_name: str) -> dict[str, Any]:
    """Re-hash a quarantined file and compare it with its record.

    Returns {"stored_name", "expected_sha256", "actual_sha256",
    "ok", "present"}. Raises FileNotFoundError for a missing record.
    """
    qdir = _quarantine_dir(quarantine_dir)
    _validate_stored_name(stored_name)
    meta_path = _meta_path(qdir, stored_name)
    if meta_path.is_symlink() or not meta_path.exists():
        raise FileNotFoundError("No quarantine record for: {}".format(stored_name))
    record = _read_meta(meta_path)
    stored = _stored_path(qdir, stored_name)
    if stored.is_symlink() or not stored.exists():
        return {"stored_name": stored_name, "expected_sha256": record.get("sha256", ""),
                "actual_sha256": "", "ok": False, "present": False}
    actual = sha256_file(stored)
    ok = actual == record.get("sha256")
    result = {"stored_name": stored_name, "expected_sha256": record.get("sha256", ""),
              "actual_sha256": actual, "ok": ok, "present": True}
    _audit_log(qdir, {"action": "verify", "stored_name": stored_name, "ok": ok,
                      "checked_at": _utc_stamp()})
    return result


def restore_file(
    quarantine_dir: str | Path, stored_name: str, destination: str | Path
) -> dict[str, Any]:
    """Restore a quarantined file after SHA-256 verification.

    The destination must be a directory (the file is restored
    under its original name inside it). The hash is verified
    before *and* after the copy. Raises ValueError on a hash
    mismatch or an unsafe destination.
    """
    qdir = _quarantine_dir(quarantine_dir)
    _validate_stored_name(stored_name)
    stored = _stored_path(qdir, stored_name)
    if stored.is_symlink() or not stored.exists():
        raise FileNotFoundError("Quarantined file not found: {}".format(stored_name))
    verification = verify_quarantine(quarantine_dir, stored_name)
    if not verification["ok"]:
        raise ValueError("Restore refused: SHA-256 mismatch for {}".format(stored_name))
    dest_dir = Path(destination)
    if dest_dir.is_symlink() or not dest_dir.is_dir():
        raise ValueError("Restore destination must be an existing directory: {}".format(destination))
    record = _read_meta(_meta_path(qdir, stored_name))
    dest = dest_dir / _safe_name(str(record.get("original_name", stored_name)))
    if dest.exists():
        raise ValueError("Restore refused: destination file already exists: {}".format(dest))
    shutil.copyfile(str(stored), str(dest))
    if sha256_file(dest) != record.get("sha256"):
        dest.unlink(missing_ok=True)
        raise ValueError("Restore failed SHA-256 verification: {}".format(stored_name))
    _audit_log(qdir, {"action": "restore", "stored_name": stored_name,
                      "destination": str(dest), "restored_at": _utc_stamp()})
    logger.info("Restored %s to %s", stored_name, dest)
    return {"stored_name": stored_name, "destination": str(dest),
            "sha256": record.get("sha256", ""), "ok": True}
