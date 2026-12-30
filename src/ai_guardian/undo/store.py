"""Persistent undo manifests and backup creation."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path


def _root(home: Path) -> Path:
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    root = home / "backups"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    return root


def list_backups(home: Path) -> list[dict]:
    root = home / "backups"
    rows = []
    if root.exists():
        for path in root.iterdir():
            try:
                row = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
                rows.append(row)
            except (OSError, ValueError):
                continue
    return sorted(rows, key=lambda x: x.get("created", ""), reverse=True)


def get_backup(home: Path, backup_id: str) -> dict | None:
    return next((x for x in list_backups(home) if x.get("id") == backup_id), None)


def prune(home: Path, keep_days: int = 7, max_total_mb: int = 5120) -> None:
    """Remove backups past their age or over the total size (always keeping the newest),
    and anything a stopped backup left behind. Run in the background, never in the hook."""
    root = home / "backups"
    if not root.exists():
        return
    rows = sorted(list_backups(home), key=lambda x: x.get("created", ""))
    listed = {row.get("id") for row in rows}
    for path in root.iterdir():  # partial copies, and folders whose manifest was never written
        if path.name.startswith(".discard-") or (path.is_dir() and path.name not in listed
                                                 and time.time() - path.stat().st_mtime > 3600):
            shutil.rmtree(path, ignore_errors=True)
    cutoff = datetime.now(timezone.utc) - timedelta(days=keep_days)
    total = sum(max(0, int(row.get("size_bytes", 0))) for row in rows)
    for row in rows[:-1]:  # the newest stays: it was just promised to someone
        try:
            old = datetime.fromisoformat(row["created"]) < cutoff
        except (ValueError, KeyError):
            old = True
        if old or total > max_total_mb * 1024 * 1024:
            _forget_refs(row)
            shutil.rmtree(root / row["id"], ignore_errors=True)
            total -= max(0, int(row.get("size_bytes", 0)))


def _forget_refs(row: dict) -> None:
    if row.get("kind") != "git" or not row.get("cwd"):
        return
    try:
        from .gitsafe import git
        refs = git(row["cwd"], "for-each-ref", "--format=%(refname)", f"refs/ai-guardian/{row['id']}/",
                   check=False).stdout.split()
        for ref in refs:
            git(row["cwd"], "update-ref", "-d", ref, check=False)
    except (OSError, subprocess.SubprocessError):
        pass


def prune_later(home: Path, keep_days: int = 7, max_total_mb: int = 5120) -> None:
    """Start pruning in a separate process that the hook doesn't wait for."""
    import sys
    try:
        subprocess.Popen([sys.executable, "-I", "-m", "ai_guardian.undo.store", "prune", str(home),
                          str(keep_days), str(max_total_mb)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        pass


def _discard(folder: Path) -> None:
    """Drop a half-made backup at once: renaming is instant, deleting it is left to prune."""
    try:
        folder.rename(folder.parent / f".discard-{folder.name}")
    except OSError:
        pass


def _redact(text: str) -> str:
    from ai_guardian.check import _redact as redact
    return redact(text)


def create_backup(home: Path, *, kind: str, summary: str, command: str, cwd: str, data: dict,
                  max_backup_mb: int = 1024, keep_days: int = 7, max_total_mb: int = 5120,
                  timeout: float = 8.0) -> dict:
    """Store an undo manifest. File copies preserve symlinks and enforce a size limit."""
    started = time.monotonic()
    root = _root(home)
    backup_id = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]
    folder = root / backup_id
    folder.mkdir(mode=0o700)
    os.chmod(folder, 0o700)
    entry = {"id": backup_id, "created": datetime.now(timezone.utc).isoformat(), "kind": kind,
             "summary": summary, "command": _redact(command)[:500], "cwd": cwd,
             "size_bytes": 0, "status": "saved", **data}
    try:
        if kind == "files":
            source_paths = [Path(p) for p in data.get("paths", [])]
            total = _measure(source_paths, max_backup_mb * 1024 * 1024, started, timeout)
            entry["size_bytes"] = total
            modes: dict[str, int] = {}
            os_name = os.uname().sysname if hasattr(os, "uname") else ""
            for idx, source in enumerate(source_paths):
                if time.monotonic() - started > timeout:
                    raise TimeoutError
                if not source.exists() and not source.is_symlink():
                    continue
                destination = folder / "files" / str(idx)
                destination.parent.mkdir(mode=0o700, exist_ok=True)
                if os_name == "Darwin":
                    result = subprocess.run(["cp", "-c", "-R", str(source), str(destination)],
                                            timeout=max(.1, timeout-(time.monotonic()-started)), capture_output=True)
                elif os_name == "Linux":
                    result = subprocess.run(["cp", "--reflink=auto", "-a", str(source), str(destination)],
                                            timeout=max(.1, timeout-(time.monotonic()-started)), capture_output=True)
                else:
                    result = None
                if result is None or result.returncode:
                    if source.is_symlink():
                        os.symlink(os.readlink(source), destination)
                    elif source.is_dir():
                        shutil.copytree(source, destination, symlinks=True)
                    else:
                        shutil.copy2(source, destination, follow_symlinks=False)
                if not source.is_symlink():
                    modes[str(idx)] = source.stat().st_mode & 0o777
                    if destination.is_file():
                        os.chmod(destination, 0o600, follow_symlinks=False)
                    for root_path, dirs, files in os.walk(destination, followlinks=False):
                        if time.monotonic() - started > timeout:
                            raise TimeoutError
                        os.chmod(root_path, 0o700, follow_symlinks=False)
                        relative_root = Path(root_path).relative_to(folder / "files")
                        for name in dirs + files:
                            copied = Path(root_path) / name
                            if copied.is_symlink():
                                continue
                            relative = str(relative_root / name)
                            modes[relative] = copied.stat().st_mode & 0o777
                            os.chmod(copied, 0o700 if copied.is_dir() else 0o600, follow_symlinks=False)
            entry["paths"] = [str(p) for p in source_paths]
            # Where each path's folder really was, so a restore can tell if it was swapped for a link since.
            entry["parents"] = [os.path.realpath(p.parent) for p in source_paths]
            entry["modes"] = modes
        _write_manifest(folder, entry)
        prune_later(home, keep_days=keep_days, max_total_mb=max_total_mb)
        return entry
    except TimeoutError:
        _discard(folder)
        raise
    except subprocess.TimeoutExpired as exc:
        _discard(folder)
        raise TimeoutError from exc
    except BaseException:
        _discard(folder)
        raise


def _measure(paths: list[Path], limit: int, started: float, timeout: float) -> int:
    total = 0
    for path in paths:
        try:
            if path.is_symlink():
                continue
            if path.is_file():
                total += path.stat().st_size
            elif path.is_dir():
                for root, dirs, files in os.walk(path, followlinks=False):
                    if time.monotonic() - started > timeout:
                        raise TimeoutError
                    dirs[:] = [d for d in dirs if not (Path(root) / d).is_symlink()]
                    for name in files:
                        item = Path(root) / name
                        if not item.is_symlink():
                            total += item.stat().st_size
                        if total > limit:
                            raise ValueError("over backup size limit")
        except FileNotFoundError:
            continue
        if total > limit:
            raise ValueError("over backup size limit")
    return total


def _write_manifest(folder: Path, entry: dict) -> None:
    path = folder / "manifest.json"
    path.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


if __name__ == "__main__":  # python -m ai_guardian.undo.store prune <home> <keep_days> <max_total_mb>
    import sys
    if len(sys.argv) == 5 and sys.argv[1] == "prune":
        prune(Path(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]))
