"""Git calls that can't run programs named in a repository's own config.

A repository's .git/config can name programs git runs while it reads the
working tree (core.fsmonitor, clean/smudge filters, hooks). An agent that can
edit files can set them, and undo backups run before you approve anything, so
every git call here switches them off, and a repository whose own config sets
filters or includes is not backed up at all."""

from __future__ import annotations

import os
import subprocess

_SAFE = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.untrackedCache=false"]
_RISKY = ("filter.", "include.", "includeif.", "core.fsmonitor", "core.hookspath", "core.sshcommand",
          "diff.external", "core.pager", "core.editor", "uploadpack.", "protocol.")


def _env() -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
    return env


def risky_config(repo: str) -> str | None:
    """The first setting in the repository's own config that could run a program, if any."""
    done = subprocess.run(["git", "-C", repo, *_SAFE, "config", "--local", "--name-only", "--list"],
                          capture_output=True, text=True, timeout=2, env=_env())
    for name in done.stdout.lower().splitlines():
        if name.startswith(_RISKY):
            return name
    return None


def git(repo: str, *args: str, timeout: float = 2, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", repo, *_SAFE, *args], capture_output=True, text=True,
                          timeout=timeout, check=check, env=_env())
