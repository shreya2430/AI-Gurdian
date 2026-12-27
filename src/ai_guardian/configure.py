"""Explicit reversible edits for a selected Claude-style MCP configuration."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

from .review import load_json, read_text
from .policy import load_policy


def atomic_write(path: Path, data: bytes):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".guardian-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def hash_bytes(data):
    return hashlib.sha256(data).hexdigest()


def configure(path: Path, name: str, policy: Path, apply: bool) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError("config must be a regular file")
    policy = policy.absolute()
    load_policy(policy)
    raw = path.read_bytes()
    config = load_json(read_text(path))
    server = config["mcpServers"][name]
    if not isinstance(server, dict) or not isinstance(server.get("command"), str) or server.get("url"):
        raise ValueError("only local stdio commands are supported")
    args = server.get("args", [])
    if not isinstance(args, list) or not all(isinstance(x, str) for x in args):
        raise ValueError("invalid server arguments")
    if server["command"] == sys.executable and "ai_guardian" in args:
        raise ValueError("server already wrapped")
    backup = path.with_name(path.name + ".guardian-backup")
    marker = path.with_name(path.name + ".guardian-state")
    if backup.exists() or marker.exists():
        raise ValueError("guardian backup already exists; uninstall or review it first")
    audit = policy.with_suffix(".audit.jsonl")
    server["args"] = ["-m", "ai_guardian", "run", "--policy", str(policy), "--audit",
                      str(audit), "--", server["command"], *args]
    server["command"] = sys.executable
    updated = (json.dumps(config, indent=2) + "\n").encode()
    if apply:
        atomic_write(backup, raw)
        atomic_write(marker, json.dumps({"original": hash_bytes(raw), "installed": hash_bytes(updated)}).encode())
        atomic_write(path, updated)
    return "installed" if apply else "preview only; selected server would be wrapped with the Guardian proxy"


def uninstall(path: Path, apply: bool) -> str:
    if path.is_symlink():
        raise ValueError("config must not be a symlink")
    backup = path.with_name(path.name + ".guardian-backup")
    marker = path.with_name(path.name + ".guardian-state")
    if backup.is_symlink() or marker.is_symlink():
        raise ValueError("invalid backup")
    state = load_json(read_text(marker))
    original = backup.read_bytes()
    if hash_bytes(original) != state["original"] or hash_bytes(path.read_bytes()) != state["installed"]:
        raise ValueError("configuration or backup changed; restore manually after reviewing differences")
    if apply:
        atomic_write(path, original)
        marker.unlink()
        backup.unlink()
    return "restored" if apply else "preview only; backup matches current installation"
