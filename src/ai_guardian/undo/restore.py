"""Restore or preview a stored undo backup."""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from pathlib import Path

from .store import get_backup


def restore(home: Path, id: str, dry_run: bool) -> dict:
    entry = get_backup(home, id)
    if not entry:
        raise ValueError(f"No backup named {id}")
    steps: list[str] = []
    folder = home / "backups" / id
    if entry["kind"] == "files":
        for idx, original in enumerate(entry.get("paths", [])):
            steps.append(f"Restore {original}")
            dst = Path(original)
            if dst.exists() or dst.is_symlink():
                aside = Path(str(dst) + f".ai-guardian-{id}")
                steps.append(f"Move existing {dst} to {aside}")
            if dry_run:
                continue
            src = folder / "files" / str(idx)
            if not src.exists() and not src.is_symlink():
                continue
            dst = Path(original)
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.exists() or dst.is_symlink():
                aside = Path(str(dst) + f".ai-guardian-{id}")
                if aside.exists() or aside.is_symlink():
                    raise FileExistsError(str(aside))
                dst.rename(aside)
                steps.append(f"Moved existing {dst} to {aside}")
            if src.is_dir() and not src.is_symlink():
                shutil.copytree(src, dst, symlinks=True)
            elif src.is_symlink():
                os.symlink(os.readlink(src), dst)
            else:
                shutil.copy2(src, dst, follow_symlinks=False)
            modes = entry.get("modes", {})
            if not dst.is_symlink():
                os.chmod(dst, modes.get(str(idx), 0o600), follow_symlinks=False)
                if dst.is_dir():
                    for root, dirs, files in os.walk(dst, followlinks=False):
                        for name in dirs + files:
                            item = Path(root) / name
                            if not item.is_symlink():
                                relative = str(Path(str(idx)) / item.relative_to(dst))
                                os.chmod(item, modes.get(relative, 0o700 if item.is_dir() else 0o600), follow_symlinks=False)
    elif entry["kind"] == "git":
        steps.append(entry.get("restore_instruction", "Restore saved Git state"))
        if entry.get("manual_only"):
            steps.append(entry.get("restore_command", ""))
        elif not dry_run:
            repo = entry.get("cwd")
            op = entry.get("git_op")
            if op == "reset-hard":
                subprocess.run(["git", "-C", repo, "reset", "--hard", entry["head"]], check=True)
            elif op in {"checkout-paths", "restore"}:
                paths = entry.get("paths", []) or ["."]
                subprocess.run(["git", "-C", repo, "checkout", entry["head"], "--", *paths], check=True)
            elif op == "branch-delete":
                subprocess.run(["git", "-C", repo, "branch", entry["branch"], entry["head"]], check=True)
            elif op == "stash-drop":
                for sha in entry.get("stash_shas", []):
                    subprocess.run(["git", "-C", repo, "stash", "store", "-m", f"AI Guardian undo {id}", sha], check=True)
            if entry.get("stash"):
                subprocess.run(["git", "-C", repo, "stash", "apply", entry["stash"]], check=True)
    elif entry["kind"] == "postgres":
        args = entry.get("restore_args", [])
        steps.append(shlex.join(args) if args else "Run pg_restore with the saved connection")
        steps.append("The password comes from PGPASSWORD or ~/.pgpass: AI Guardian never saves it.")
        if not dry_run and args:
            subprocess.run(args, cwd=entry.get("cwd"), env=os.environ.copy(), check=True)
    else:
        steps.append("This backup kind has no automatic restore")
    return {"id": id, "steps": steps, "dry_run": dry_run}
