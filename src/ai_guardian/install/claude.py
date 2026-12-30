"""Reading and changing what Claude Code has installed: MCP servers, skills, plugins.

Changes go through the `claude` command when it's there (`claude mcp add-json`,
`claude mcp remove`), because Claude Code rewrites ~/.claude.json itself and a
second writer could lose its changes. Deny rules for switched-off tools go in
settings.json; skills are copied into the skills folder. Every change is
recorded in AI Guardian's installs.json so it can be reversed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from ..guard.config import guardian_home

RECORD = "installs.json"


@dataclass(frozen=True)
class Paths:
    config_dir: Path  # ~/.claude (or CLAUDE_CONFIG_DIR)
    claude_json: Path  # ~/.claude.json: user and local MCP servers
    project: Path | None = None

    @property
    def user_settings(self) -> Path:
        return self.config_dir / "settings.json"

    @property
    def user_skills(self) -> Path:
        return self.config_dir / "skills"

    def settings_for(self, scope: str) -> Path:
        if scope == "user" or self.project is None:
            return self.user_settings
        name = "settings.local.json" if scope == "local" else "settings.json"
        return self.project / ".claude" / name


def claude_paths(project: Path | None = None, config_dir: Path | None = None) -> Paths:
    env = os.environ.get("CLAUDE_CONFIG_DIR")
    if config_dir is not None or env:
        base = Path(config_dir or env or "").expanduser()
        return Paths(base, base / ".claude.json", project)
    return Paths(Path.home() / ".claude", Path.home() / ".claude.json", project)


def tool_prefix(server: str) -> str:
    """Claude Code's name for a server's tools: mcp__<server>__<tool>."""
    return "mcp__" + re.sub(r"[^A-Za-z0-9_-]", "_", server)


def tool_rule(server: str, tool: str) -> str:
    """The name Claude Code gives one tool, which deny rules and the usage log use:
    it replaces anything but letters, digits, _ and - in both parts."""
    return f"{tool_prefix(server)}__{re.sub(r'[^A-Za-z0-9_-]', '_', tool)}"


# -- reading -------------------------------------------------------------------


def _read(path: Path) -> dict:
    return _read_strict(path) or {}


def _read_strict(path: Path) -> dict | None:
    """The file's JSON object; {} if there's no file; None if it exists but isn't a JSON object."""
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return None
    return data if isinstance(data, dict) else None


@dataclass
class Installed:
    servers: list[dict] = field(default_factory=list)  # name, scope, entry, where
    skills: list[dict] = field(default_factory=list)  # name, description, path, scope
    plugins: list[dict] = field(default_factory=list)  # id, enabled, path, components
    denied: list[str] = field(default_factory=list)  # deny rules in effect


def installed(paths: Paths) -> Installed:
    result = Installed()
    user = _read(paths.claude_json)
    for name, entry in (user.get("mcpServers") or {}).items():
        if isinstance(entry, dict):
            result.servers.append({"name": name, "scope": "user", "entry": entry, "where": str(paths.claude_json)})
    if paths.project is not None:
        projects = user.get("projects") or {}
        for key, data in projects.items() if isinstance(projects, dict) else []:
            if _same(key, paths.project) and isinstance(data, dict):
                for name, entry in (data.get("mcpServers") or {}).items():
                    if isinstance(entry, dict):
                        result.servers.append({"name": name, "scope": "local", "entry": entry, "where": str(paths.claude_json)})
        for name, entry in (_read(paths.project / ".mcp.json").get("mcpServers") or {}).items():
            if isinstance(entry, dict):
                result.servers.append({"name": name, "scope": "project", "entry": entry,
                                       "where": str(paths.project / ".mcp.json")})
    for root, scope in ((paths.user_skills, "user"), ((paths.project / ".claude" / "skills") if paths.project else None, "project")):
        if root and root.is_dir():
            for skill in sorted(root.iterdir()):
                if (skill / "SKILL.md").is_file() and not skill.is_symlink():
                    result.skills.append({"name": skill.name, "description": _skill_description(skill / "SKILL.md"),
                                          "path": str(skill), "scope": scope,
                                          "source": _read(skill / ".ai-guardian.json").get("source")})
    enabled: dict = {}
    for settings in (paths.user_settings, paths.settings_for("project"), paths.settings_for("local")):
        data = _read(settings)
        if isinstance(data.get("enabledPlugins"), dict):
            enabled.update(data["enabledPlugins"])
        deny = (data.get("permissions") or {}).get("deny") if isinstance(data.get("permissions"), dict) else None
        if isinstance(deny, list):
            result.denied += [str(rule) for rule in deny]
    for plugin_id, on in sorted(enabled.items()):
        result.plugins.append({"id": plugin_id, "enabled": on is True, "path": _plugin_path(paths, plugin_id)})
    return result


def _skill_description(path: Path) -> str:
    try:
        text = path.read_text(errors="replace")[:4000]
    except OSError:
        return ""
    if not text.startswith("---"):
        return ""
    try:
        meta = yaml.safe_load(text.split("---", 2)[1])
    except (IndexError, yaml.YAMLError):
        return ""
    description = meta.get("description") if isinstance(meta, dict) else None
    return " ".join(str(description).split())[:300] if description else ""


def _plugin_path(paths: Paths, plugin_id: str) -> str | None:
    name, _, marketplace = plugin_id.partition("@")
    base = paths.config_dir / "plugins" / "cache" / marketplace / name
    try:
        versions = sorted((p for p in base.iterdir() if p.is_dir()), key=lambda p: p.stat().st_mtime)
    except OSError:
        return None
    return str(versions[-1]) if versions else None


def _same(text: str, path: Path) -> bool:
    try:
        return Path(text).expanduser().resolve() == path.resolve()
    except (OSError, RuntimeError):
        return False


# -- the record of what AI Guardian changed --------------------------------------


def load_record(home: Path | None = None) -> dict:
    data = _read((home or guardian_home()) / RECORD)
    data.setdefault("servers", {})
    data.setdefault("skills", {})
    return data


def save_record(record: dict, home: Path | None = None) -> None:
    home = home or guardian_home()
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    _write_json(home / RECORD, record)


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2)
            stream.write("\n")
        if path.exists():
            os.chmod(temp, path.stat().st_mode & 0o777)
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def backup_file(path: Path, home: Path | None = None) -> Path | None:
    """Keep a copy of a settings file before AI Guardian changes it."""
    if not path.exists():
        return None
    folder = (home or guardian_home()) / "config-backups"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = folder / f"{time.strftime('%Y%m%d-%H%M%S')}-{path.name}"
    shutil.copy2(path, target)
    return target


# -- changing ------------------------------------------------------------------


def _claude_cli() -> str | None:
    configured = os.environ.get("AI_GUARDIAN_CLAUDE_BIN")
    if configured is not None:
        return configured or None
    return shutil.which("claude")


def add_server(paths: Paths, name: str, entry: dict, scope: str = "user", home: Path | None = None) -> str:
    """Add an MCP server. Returns how it was added, in words."""
    cli = _claude_cli()
    if cli:
        args = [cli, "mcp", "add-json", name, json.dumps(entry), "--scope", scope]
        done = subprocess.run(args, capture_output=True, text=True, timeout=60,
                              cwd=str(paths.project) if paths.project else None)
        if done.returncode != 0:
            raise RuntimeError((done.stderr or done.stdout).strip().splitlines()[-1] if (done.stderr or done.stdout).strip()
                               else "claude mcp add-json failed")
        return f"added with `claude mcp add-json` ({scope} scope)"
    target = paths.project / ".mcp.json" if scope == "project" and paths.project else paths.claude_json
    data = _read(target)
    if scope == "local" and paths.project is not None:
        projects = data.setdefault("projects", {})
        servers = projects.setdefault(str(paths.project.resolve()), {}).setdefault("mcpServers", {})
    else:
        servers = data.setdefault("mcpServers", {})
    if name in servers:
        raise RuntimeError(f"There's already a server called {name}. Pick another name with --name.")
    backup_file(target, home)
    servers[name] = entry
    _write_json(target, data)
    return f"added to {target}"


def remove_server(paths: Paths, name: str, scope: str = "user", home: Path | None = None) -> str:
    cli = _claude_cli()
    if cli:
        done = subprocess.run([cli, "mcp", "remove", name, "--scope", scope], capture_output=True, text=True,
                              timeout=60, cwd=str(paths.project) if paths.project else None)
        if done.returncode != 0:
            raise RuntimeError((done.stderr or done.stdout).strip() or "claude mcp remove failed")
        return f"removed with `claude mcp remove` ({scope} scope)"
    target = paths.project / ".mcp.json" if scope == "project" and paths.project else paths.claude_json
    data = _read(target)
    servers = data.get("mcpServers") or {}
    if scope == "local" and paths.project is not None:
        servers = ((data.get("projects") or {}).get(str(paths.project.resolve())) or {}).get("mcpServers") or {}
    if name not in servers:
        raise RuntimeError(f"No server called {name} in {scope} scope.")
    backup_file(target, home)
    del servers[name]
    _write_json(target, data)
    return f"removed from {target}"


def set_denied(paths: Paths, scope: str, add: list[str] = (), remove: list[str] = (), home: Path | None = None) -> Path:
    """Add or remove deny rules (permissions.deny) in the scope's settings.json."""
    target = paths.settings_for(scope)
    data = _read_strict(target)
    if data is None:
        raise RuntimeError(f"{target} can't be read as JSON, so AI Guardian won't change it.")
    permissions = data.setdefault("permissions", {})
    if not isinstance(permissions, dict):
        raise RuntimeError(f"{target} has an unexpected permissions value.")
    deny = permissions.setdefault("deny", [])
    if not isinstance(deny, list):
        raise RuntimeError(f"{target} has an unexpected permissions.deny value.")
    changed = False
    for rule in add:
        if rule not in deny:
            deny.append(rule)
            changed = True
    for rule in remove:
        while rule in deny:
            deny.remove(rule)
            changed = True
    if changed:
        backup_file(target, home)
        _write_json(target, data)
    return target


SKILL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def install_skill(paths: Paths, source: Path, name: str, origin: str, scope: str = "user") -> Path:
    """Copy one skill folder into Claude Code's skills folder, remembering where it came from."""
    from ..vet.files import SKIP_DIRS

    if not SKILL_NAME.fullmatch(name or ""):
        raise ValueError(f"{name!r} isn't a usable skill name: use letters, numbers, '.', '-' and '_' only.")
    root = paths.user_skills if scope == "user" or paths.project is None else paths.project / ".claude" / "skills"
    target = root / name
    if target.resolve().parent != root.resolve():
        raise ValueError(f"{name!r} would be installed outside {root}.")
    if target.exists():
        raise RuntimeError(f"A skill called {name} is already installed at {target}.")
    links = [p for p in source.rglob("*") if p.is_symlink() and not (set(p.relative_to(source).parts) & SKIP_DIRS)]
    if links:
        raise ValueError(f"The skill {name} contains a link ({links[0].relative_to(source)}), which the check doesn't "
                         "follow, so it isn't installed. Copy the files it points to by hand if you trust them.")
    root.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, target, symlinks=True, ignore=shutil.ignore_patterns(*SKIP_DIRS))
    _write_json(target / ".ai-guardian.json", {"source": origin, "installed": time.strftime("%Y-%m-%dT%H:%M:%S")})
    return target


def set_aside(path: Path, home: Path | None = None) -> Path:
    """Move a skill (or anything) into AI Guardian's trash instead of deleting it."""
    trash = (home or guardian_home()) / "trash" / time.strftime("%Y%m%d-%H%M%S")
    trash.mkdir(parents=True, exist_ok=True)
    target = trash / path.name
    shutil.move(str(path), str(target))
    return target
