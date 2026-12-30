"""AI Guardian's settings: <home>/config.toml.

    version = 1
    strict = false
    development = ["host:localhost", "supabase:abcd1234"]

    [[sql_tools]]
    tool = "mcp__mydb__run"
    argument = "statement"

A file that can't be read gives safe defaults (strict off, nothing marked as
development) plus an error that every message mentions, so a broken file
neither blocks everything nor lets writes through.
"""

from __future__ import annotations

import fnmatch
import json
import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .targets import KINDS, Target

CONFIG_NAME = "config.toml"
HEADER = '# AI Guardian settings. Change with "guardian dev" and "guardian strict", or edit by hand.'
_KNOWN_KEYS = {"version", "strict", "development", "sql_tools", "undo"}


@dataclass(frozen=True)
class SqlToolRule:
    tool: str
    argument: str


@dataclass(frozen=True)
class Config:
    strict: bool = False
    development: tuple[str, ...] = ()
    sql_tools: tuple[SqlToolRule, ...] = ()
    error: str | None = None
    undo_enabled: bool = True
    undo_max_backup_mb: int = 1024
    undo_keep_days: int = 7
    undo_max_total_mb: int = 5120
    undo_timeout_seconds: int = 6


def guardian_home() -> Path:
    configured = os.environ.get("AI_GUARDIAN_HOME")
    return Path(configured) if configured else Path.home() / ".ai-guardian"


def load_config(home: Path | None = None) -> Config:
    path = (home or guardian_home()) / CONFIG_NAME
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return Config()
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return Config(error=f"{path} can't be read ({exc})")

    problems: list[str] = []
    unknown = sorted(set(data) - _KNOWN_KEYS)
    if unknown:
        problems.append(f"unknown setting {', '.join(unknown)}")
    if data.get("version", 1) != 1:
        problems.append("version must be 1")
    strict = data.get("strict", False)
    if not isinstance(strict, bool):
        problems.append("strict must be true or false")
    development = data.get("development", [])
    if not isinstance(development, list) or not all(isinstance(item, str) for item in development):
        problems.append("development must be a list of text")
    rules: list[SqlToolRule] = []
    entries = data.get("sql_tools", [])
    if not isinstance(entries, list):
        problems.append("sql_tools must be a list of [[sql_tools]] tables")
        entries = []
    for entry in entries:
        if (
            isinstance(entry, dict)
            and isinstance(entry.get("tool"), str)
            and isinstance(entry.get("argument"), str)
        ):
            rules.append(SqlToolRule(entry["tool"], entry["argument"]))
        else:
            problems.append("each [[sql_tools]] needs text values for tool and argument")

    undo = data.get("undo", {})
    undo_enabled, undo_max_backup_mb, undo_keep_days, undo_max_total_mb, undo_timeout_seconds = True, 1024, 7, 5120, 6
    if not isinstance(undo, dict):
        problems.append("undo must be a table")
    else:
        for key, default in (("enabled", True), ("max_backup_mb", 1024), ("keep_days", 7), ("max_total_mb", 5120), ("timeout_seconds", 8)):
            value = undo.get(key, default)
            if key == "enabled" and isinstance(value, bool):
                undo_enabled = value
            elif key != "enabled" and isinstance(value, int) and value >= 0:
                if key == "max_backup_mb": undo_max_backup_mb = value
                elif key == "keep_days": undo_keep_days = value
                elif key == "max_total_mb": undo_max_total_mb = value
                else: undo_timeout_seconds = min(value, 6)
            else:
                problems.append(f"undo.{key} has an invalid value")

    if problems:
        # Keep the SQL tools that are well formed: checking more calls is the
        # safe direction. Strict mode and development marks are dropped.
        return Config(sql_tools=tuple(rules), error=f"{path} has a problem: {'; '.join(problems)}")
    return Config(strict=strict, development=tuple(development), sql_tools=tuple(rules),
                  undo_enabled=undo_enabled, undo_max_backup_mb=undo_max_backup_mb,
                  undo_keep_days=undo_keep_days, undo_max_total_mb=undo_max_total_mb,
                  undo_timeout_seconds=undo_timeout_seconds)


def save_config(cfg: Config, home: Path | None = None) -> Path:
    import tempfile  # only needed when saving; keeps the hook's start-up fast

    home = home or guardian_home()
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    lines = [HEADER, "version = 1", f"strict = {'true' if cfg.strict else 'false'}"]
    if cfg.development:
        lines.append("development = [")
        lines.extend(f"  {_toml_string(pattern)}," for pattern in cfg.development)
        lines.append("]")
    else:
        lines.append("development = []")
    lines.extend(["", "[undo]", f"enabled = {'true' if cfg.undo_enabled else 'false'}",
                  f"max_backup_mb = {cfg.undo_max_backup_mb}", f"keep_days = {cfg.undo_keep_days}",
                  f"max_total_mb = {cfg.undo_max_total_mb}", f"timeout_seconds = {cfg.undo_timeout_seconds}"])
    for rule in cfg.sql_tools:
        lines += ["", "[[sql_tools]]", f"tool = {_toml_string(rule.tool)}",
                  f"argument = {_toml_string(rule.argument)}"]
    path = home / CONFIG_NAME
    handle, temporary = tempfile.mkstemp(dir=home, prefix=".config-", suffix=".toml")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write("\n".join(lines) + "\n")
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return path


def is_development(target: Target, cfg: Config) -> bool:
    if target.kind not in KINDS or not target.ident:
        return False
    key = target.key().lower()
    for pattern in cfg.development:
        pattern = pattern.strip().lower()
        if pattern.split(":", 1)[0] in KINDS and fnmatch.fnmatchcase(key, pattern):
            return True
    return False


def normalise_pattern(text: str) -> str:
    """Turn what a person types into a development pattern.

    "localhost" and "127.0.0.1" mean host:...; a postgres:// URL means its
    host. Other targets use a known kind such as host:, mcp:, path: or cloud:.
    """
    text = text.strip()
    if not text:
        raise ValueError("give a database, for example host:localhost or supabase:<project id>")
    if text.lower().startswith(("postgres://", "postgresql://")):
        host = urlsplit(text).hostname
        if not host:
            raise ValueError("that connection string has no host name")
        return f"host:{host.lower()}"
    if ":" not in text:
        return f"host:{text.lower()}"
    kind, ident = text.split(":", 1)
    kind, ident = kind.strip().lower(), ident.strip()
    if kind not in KINDS:
        raise ValueError(f"'{kind}:' isn't a kind AI Guardian knows; use host:, mcp:, supabase:, neon: or path:")
    if not ident:
        raise ValueError(f"say which {kind} target, for example {kind}:<name>")
    return f"{kind}:{ident.lower() if kind == 'host' else ident}"


def _toml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)
