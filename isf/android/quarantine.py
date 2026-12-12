"""Malware Sample Quarantine Manager (defensive, never executes).

Isolates a suspicious file by *copying* it into a quarantine
directory, verifying the copy with SHA-256, and writing a metadata
record + an audit-log entry. The original file is left untouched
unless the analyst explicitly asks for a move; even then the
source is removed only after the quarantined copy is verified and
recorded, so a failed verification can never delete the only copy.

Samples are stored with restrictive permissions (0600 files in a
0700 directory), created with O_EXCL and opened without following
symlinks where the platform supports it, so a planted symlink
cannot redirect a sample write or read. Quarantined files are
never executed, opened, or scanned in place.

Restore copies a file back only when its recorded SHA-256 still
matches, and only into a destination the analyst names. Path
traversal, absolute destinations outside the chosen directory and
symlinks are all rejected.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from isf.android import is_safe_stored_name

logger = logging.getLogger("isf")

MAX_SAMPLE_SIZE = 500 * 1024 * 1024  # 500 MB sanity cap
MAX_META_BYTES = 1024 * 1024

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _quarantine_dir(path: str | Path) -> Path:
    """Return the quarantine directory, refusing symlinked ones."""
    qdir = Path(path)
    if qdir.is_symlink():
        raise ValueError("Refusing a symlinked quarantine directory: {}".format(path))
    return qdir


def _ensure_quarantine_dir(path: str | Path) -> Path:
    """Create (0700) or validate the quarantine directory.

    The directory is re-checked after creation: if a symlink was
    swapped in, it is refused rather than followed.
    """
    qdir = _quarantine_dir(path)
    try:
        os.makedirs(qdir, mode=0o700, exist_ok=True)
    except FileExistsError:
        pass
    if qdir.is_symlink() or not qdir.is_dir():
        raise ValueError("Quarantine path is not a directory: {}".format(path))
    try:
        os.chmod(qdir, 0o700)
    except OSError:
        pass
    return qdir


def _stored_path(qdir: Path, stored_name: str) -> Path:
    if not is_safe_stored_name(stored_name):
        raise ValueError("Unsafe quarantine stored name: {!r}".format(stored_name))
    return qdir / stored_name


def _meta_path(qdir: Path, stored_name: str) -> Path:
    _validate_stored_name(stored_name)
    return qdir / (stored_name + ".json")


def _validate_stored_name(stored_name: str) -> None:
    if not is_safe_stored_name(stored_name):
        raise ValueError("Unsafe quarantine stored name: {!r}".format(stored_name))


def _open_read_nofollow(path: Path) -> int:
    """Open a regular file for reading without following symlinks."""
    fd = os.open(path, os.O_RDONLY | _NOFOLLOW | _CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Path is not a regular file: {}".format(path))
    except BaseException:
        os.close(fd)
        raise
    return fd


def _hash_fd(fd: int) -> str:
    digest = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            break
        digest.update(chunk)
    return digest.hexdigest()


def sha256_file(path: Path) -> str:
    """SHA-256 hex digest of a file (streamed, symlink-refusing)."""
    fd = _open_read_nofollow(Path(path))
    try:
        return _hash_fd(fd)
    finally:
        os.close(fd)


def _copy_verified(src_fd: int, dest: Path, expected_digest: str) -> None:
    """Copy src_fd to a new 0600 dest and verify its SHA-256.

    The destination is created O_EXCL without following symlinks:
    a pre-planted symlink or file at the destination makes the
    copy fail instead of being followed or overwritten.  On any
    failure only the new destination is removed; the source is
    never touched here.
    """
    dest_fd = os.open(
        dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _CLOEXEC,
        0o600)
    try:
        os.fchmod(dest_fd, 0o600)
        digest = hashlib.sha256()
        total = 0
        os.lseek(src_fd, 0, os.SEEK_SET)
        while True:
            chunk = os.read(src_fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SAMPLE_SIZE:
                raise ValueError("Sample exceeds the 500 MB limit")
            digest.update(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(dest_fd, view)
                view = view[written:]
        os.fsync(dest_fd)
        if digest.hexdigest() != expected_digest:
            raise ValueError("Copy failed SHA-256 verification")
    except BaseException:
        os.close(dest_fd)
        try:
            dest.unlink()
        except OSError:
            pass
        raise
    os.close(dest_fd)
    # Re-read the stored copy (no-follow) and verify it on disk.
    if sha256_file(dest) != expected_digest:
        try:
            dest.unlink()
        except OSError:
            pass
        raise ValueError("Stored copy failed SHA-256 verification")


def _read_meta(meta_path: Path) -> dict[str, Any]:
    """Read one quarantine metadata record, size-capped, no-follow."""
    fd = _open_read_nofollow(meta_path)
    try:
        if os.fstat(fd).st_size > MAX_META_BYTES:
            raise ValueError(
                "Quarantine metadata exceeds the 1 MB limit: {}".format(meta_path))
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_META_BYTES:
                raise ValueError(
                    "Quarantine metadata exceeds the 1 MB limit: {}".format(meta_path))
            chunks.append(chunk)
    finally:
        os.close(fd)
    data = json.loads(b"".join(chunks).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Quarantine metadata is not a JSON object")
    return data


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _safe_name(name: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name)
    return cleaned or "sample"


def _write_private(path: Path, text: str, append: bool = False) -> None:
    """Write a 0600 file without following a planted symlink."""
    flags = os.O_WRONLY | os.O_CREAT | _NOFOLLOW | _CLOEXEC
    flags |= os.O_APPEND if append else os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        data = text.encode("utf-8")
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
    finally:
        os.close(fd)


def _audit_log(quarantine_dir: Path, entry: dict[str, Any]) -> None:
    """Append one JSON audit entry (append-only, 0600, no-follow)."""
    _write_private(quarantine_dir / "quarantine.log",
                   json.dumps(entry, ensure_ascii=False) + "\n", append=True)


def quarantine_file(
    source: str | Path,
    quarantine_dir: str | Path,
    move: bool = False,
) -> dict[str, Any]:
    """Copy (or move, if ``move=True``) a file into quarantine.

    Returns the quarantine record.  The copy is verified by
    re-hashing it on disk; the source is removed for a move only
    after that verified, recorded copy exists, so a verification
    failure always leaves the original in place.  The file is
    never executed.
    """
    src = Path(source)
    try:
        src_stat = os.lstat(src)
    except FileNotFoundError:
        raise FileNotFoundError("Sample not found: {}".format(source)) from None
    if stat.S_ISLNK(src_stat.st_mode):
        raise ValueError("Refusing to quarantine a symlink: {}".format(source))
    if not stat.S_ISREG(src_stat.st_mode):
        raise ValueError("Sample path is not a file: {}".format(source))
    if src_stat.st_size > MAX_SAMPLE_SIZE:
        raise ValueError("Sample exceeds the 500 MB limit: {}".format(source))
    qdir = _ensure_quarantine_dir(quarantine_dir)

    src_fd = _open_read_nofollow(src)
    try:
        opened = os.fstat(src_fd)
        # Re-check identity after opening: the path must still be
        # the same regular file we stat'ed, not a swapped symlink.
        if (opened.st_dev, opened.st_ino) != (src_stat.st_dev, src_stat.st_ino):
            raise ValueError("Sample changed while opening: {}".format(source))
        if opened.st_size > MAX_SAMPLE_SIZE:
            raise ValueError("Sample exceeds the 500 MB limit: {}".format(source))
        digest = _hash_fd(src_fd)
        stored_name = "{}_{}".format(digest[:12], _safe_name(src.name))
        dest = qdir / stored_name
        if dest.exists() or dest.is_symlink():
            raise ValueError("Sample already quarantined as: {}".format(stored_name))
        try:
            _copy_verified(src_fd, dest, digest)
        except FileExistsError:
            raise ValueError(
                "Sample already quarantined as: {}".format(stored_name)) from None
        except ValueError as exc:
            raise ValueError(
                "Quarantine copy failed SHA-256 verification: {} "
                "(original left in place)".format(src.name)) from exc
        record = {
            "original_path": str(src),
            "original_name": src.name,
            "stored_name": stored_name,
            "sha256": digest,
            "size_bytes": opened.st_size,
            "quarantined_at": _utc_stamp(),
            "moved": bool(move),
        }
        _write_private(qdir / (stored_name + ".json"),
                       json.dumps(record, indent=2))
        _audit_log(qdir, {"action": "quarantine", **record})
        if move:
            # Only now — verified copy + record on disk — may the
            # source go.  Confirm the path is still the same file
            # before unlinking; if it changed, keep both copies.
            current = os.lstat(src)
            if (stat.S_ISLNK(current.st_mode)
                    or (current.st_dev, current.st_ino)
                    != (opened.st_dev, opened.st_ino)):
                raise ValueError(
                    "Source changed during quarantine; verified copy "
                    "kept and original left in place: {}".format(source))
            os.unlink(src)
    finally:
        os.close(src_fd)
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
            if not is_safe_stored_name(data["stored_name"]):
                continue
            stored = qdir / str(data["stored_name"])
            data = dict(data)
            data["present"] = stored.exists() and not stored.is_symlink()
            records.append(data)
    return records


def verify_quarantine(quarantine_dir: str | Path, stored_name: str) -> dict[str, Any]:
    """Re-hash a quarantined file and compare it with its record."""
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
    under its original name inside it, mode 0600, never following
    a planted symlink and never overwriting).  The hash is
    verified before *and* after the copy; on failure only the new
    destination is removed and the quarantined copy remains.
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
    if dest.exists() or dest.is_symlink():
        raise ValueError("Restore refused: destination file already exists: {}".format(dest))
    stored_fd = _open_read_nofollow(stored)
    try:
        try:
            _copy_verified(stored_fd, dest, str(record.get("sha256", "")))
        except FileExistsError:
            raise ValueError(
                "Restore refused: destination file already exists: {}".format(dest)) from None
        except ValueError as exc:
            raise ValueError(
                "Restore failed SHA-256 verification: {}".format(stored_name)) from exc
    finally:
        os.close(stored_fd)
    _audit_log(qdir, {"action": "restore", "stored_name": stored_name,
                      "destination": str(dest), "restored_at": _utc_stamp()})
    logger.info("Restored %s to %s", stored_name, dest)
    return {"stored_name": stored_name, "destination": str(dest),
            "sha256": record.get("sha256", ""), "ok": True}
