"""The decision log: <home>/decisions.jsonl.

One JSON object per line. It never holds SQL text, commands, connection
strings or passwords: only the statement kinds and pglast's fingerprint
(which ignores literal values). It rotates to decisions.jsonl.1 at 5 MB.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Mapping

from .config import guardian_home

try:  # POSIX only; Windows isn't supported in v1.
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

LOG_NAME = "decisions.jsonl"
MAX_LOG_BYTES = 5 * 1024 * 1024


def log_decision(record: Mapping[str, object], home: Path | None = None) -> None:
    """Append one record. Never raises: logging must not break the hook."""
    try:
        home = home or guardian_home()
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = home / LOG_NAME
        line = (json.dumps(dict(record), ensure_ascii=True, default=str) + "\n").encode("utf-8")
        _rotate_if_needed(path)
        # One write() under O_APPEND: lines from parallel hooks don't interleave.
        handle = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(handle, line)
        finally:
            os.close(handle)
    except Exception:  # noqa: BLE001
        pass


def read_log(limit: int = 50, home: Path | None = None) -> list[dict]:
    """The newest records, oldest first. Lines that aren't JSON are skipped."""
    path = (home or guardian_home()) / LOG_NAME
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    records: list[dict] = []
    for line in reversed(lines):
        if len(records) >= limit:
            break
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return list(reversed(records))


def _rotate_if_needed(path: Path) -> None:
    try:
        if path.stat().st_size < MAX_LOG_BYTES:
            return
    except FileNotFoundError:
        return
    with open(path.with_name(LOG_NAME + ".lock"), "a") as lock:
        if fcntl is not None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            if path.stat().st_size >= MAX_LOG_BYTES:  # another hook may have rotated it
                os.replace(path, path.with_name(LOG_NAME + ".1"))
        except FileNotFoundError:
            pass
        finally:
            if fcntl is not None:
                fcntl.flock(lock, fcntl.LOCK_UN)
