"""Restore or preview a stored undo backup."""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from pathlib import Path

from .gitsafe import git
from .store import get_backup


def restore(home: Path, id: str, dry_run: bool) -> dict:
    entry = get_backup(home, id)
    if not entry:
        raise ValueError(f"No backup named {id}")
    steps: list[str] = []
    folder = home / "backups" / id
    if entry["kind"] == "files":
        parents = entry.get("parents") or []
        for idx, original in enumerate(entry.get("paths", [])):
            if idx < len(parents) and os.path.realpath(Path(original).parent) != parents[idx]:
                raise ValueError(f"{Path(original).parent} now leads somewhere else (a folder on its way was replaced "
                                 "by a link), so restoring could write in the wrong place. Nothing was restored.")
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
        else:
            repo = entry.get("cwd")
            op = entry.get("git_op")
            if op in {"reset-hard", "checkout-paths", "restore"}:
                current = git(repo, "branch", "--show-current").stdout.strip()
                if entry.get("branch") and current != entry["branch"]:
                    raise ValueError(f"You're on {current or 'a detached HEAD'} now, but the backup was taken on "
                                     f"{entry['branch']}. Switch to {entry['branch']} first.")
                steps.append(f"Save what's there now as refs/ai-guardian/{id}/before-restore, so nothing is lost")
            if not dry_run:
                if op in {"reset-hard", "checkout-paths", "restore"}:
                    now = git(repo, "stash", "create", "AI Guardian: before restore").stdout.strip()
                    now = now or git(repo, "rev-parse", "HEAD").stdout.strip()
                    git(repo, "update-ref", f"refs/ai-guardian/{id}/before-restore", now)
                if op == "reset-hard":
                    git(repo, "reset", "--hard", entry["head"], timeout=120)
                elif op in {"checkout-paths", "restore"}:
                    git(repo, "checkout", entry["head"], "--", *(entry.get("paths", []) or ["."]), timeout=120)
                elif op == "branch-delete":
                    git(repo, "branch", entry["branch"], entry["head"])
                elif op == "stash-drop":
                    for sha in entry.get("stash_shas", []):
                        git(repo, "stash", "store", "-m", f"AI Guardian undo {id}", sha)
                if entry.get("stash"):
                    git(repo, "stash", "apply", entry["stash"], timeout=120)
    elif entry["kind"] == "postgres":
        args = entry.get("restore_args", [])
        steps.append(shlex.join(args) if args else "Run pg_restore with the saved connection")
        steps.append("The password comes from PGPASSWORD or ~/.pgpass: AI Guardian never saves it.")
        if not dry_run and args:
            subprocess.run(args, cwd=entry.get("cwd"), env=os.environ.copy(), check=True)
    else:
        steps.append("This backup kind has no automatic restore")
    return {"id": id, "steps": steps, "dry_run": dry_run}
