"""Installing only what you need, and removing what you don't use.

A plan is: the server's config entry (pinned to the version that was checked),
which of its tools stay on, and which get a deny rule. Applying it records
everything in installs.json, so `guardian remove` can undo it exactly.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..guard.config import guardian_home
from ..vet.subject import Subject
from . import claude

PRESETS = {
    "read-only": {"reads"},
    "no-delete": {"reads", "changes", "sends-out", "other"},
    "all": {"reads", "changes", "destructive", "runs-commands", "sends-out", "other"},
}
PRESET_LABELS = {
    "read-only": "Read-only: it can look things up but not change anything",
    "no-delete": "Everything except deleting things and running commands",
    "all": "Everything it offers",
}


def server_entry(subject: Subject) -> dict:
    """The MCP config entry, pinned to the version that was checked."""
    env = {key: "${" + key + "}" for key in subject.env_keys}
    if subject.kind == "npm":
        spec = f"{subject.name}@{subject.version}" if subject.version else subject.name
        entry = {"command": "npx", "args": ["-y", spec, *subject.args]}
    elif subject.kind == "pypi":
        spec = f"{subject.name}=={subject.version}" if subject.version else subject.name
        if subject.command and subject.command[0] != subject.name:
            entry = {"command": "uvx", "args": ["--from", spec, subject.command[0], *subject.args]}
        else:
            entry = {"command": "uvx", "args": [spec, *subject.args]} if not subject.version else \
                {"command": "uvx", "args": ["--from", spec, subject.name, *subject.args]}
    elif subject.kind == "docker":
        flags = []
        for key in subject.env_keys:
            flags += ["-e", key]
        entry = {"command": "docker", "args": ["run", "-i", "--rm", *flags, subject.name, *subject.args]}
    elif subject.kind == "remote":
        entry = {"type": "sse" if subject.name.rstrip("/").endswith("/sse") else "http", "url": subject.name}
    else:
        raise ValueError(f"AI Guardian can't install a {subject.kind} server automatically.")
    if env and subject.kind != "remote":
        entry["env"] = env
    return entry


def default_name(subject: Subject) -> str:
    if subject.label:
        return subject.label
    base = subject.name.rstrip("/").split("/")[-1]
    if subject.kind == "remote":
        base = re.sub(r"^(?:www|mcp|api)\.", "", subject.name.split("//", 1)[-1].split("/")[0]).split(".")[0]
    base = re.sub(r"^(?:mcp-server-|server-|mcp-)|(?:-mcp-server|-mcp|_mcp)$", "", base.split(":")[0])
    return re.sub(r"[^A-Za-z0-9_-]", "-", base).strip("-")[:40] or "server"


def preset_for(needs: str) -> str:
    """What someone says they need, as one of the presets."""
    text = needs.lower()
    if re.search(r"\b(?:everything|all|full|any)\b", text):
        return "all"
    if re.search(r"\b(?:write|change|edit|create|update|insert|add|send|post|manage|deploy|commit)\w*", text):
        return "no-delete"
    return "read-only"


def choose(tools: list[dict], preset: str | None = None, only: list[str] | None = None) -> tuple[list[str], list[str]]:
    """(kept, switched off) tool names."""
    names = [t["name"] for t in tools]
    if only:
        wanted = {n.strip() for n in only if n.strip()}
        unknown = wanted - set(names)
        if unknown:
            raise ValueError(f"It has no tool called {', '.join(sorted(unknown))}.")
        keep = [n for n in names if n in wanted]
    else:
        groups = PRESETS[preset or "all"]
        keep = [t["name"] for t in tools if t.get("group", "other") in groups]
    return keep, [n for n in names if n not in keep]


def _pin(tool: dict) -> str:
    data = json.dumps({k: tool.get(k) for k in ("name", "description", "inputSchema")}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(data.encode()).hexdigest()[:16]


@dataclass
class Applied:
    name: str
    steps: list[str] = field(default_factory=list)


def install_server(paths: claude.Paths, subject: Subject, name: str, tools: list[dict], keep: list[str],
                   scope: str = "user", verdict: str = "", home: Path | None = None) -> Applied:
    home = home or guardian_home()
    entry = server_entry(subject)
    applied = Applied(name)
    off = [t["name"] for t in tools if t["name"] not in keep]
    rules = list(dict.fromkeys(claude.tool_rule(name, tool) for tool in off))
    # Switch tools off before the server exists, so a failure never leaves it running with everything on.
    target = claude.set_denied(paths, scope, add=rules, home=home) if rules else None
    try:
        applied.steps.append(f"Server {name}: " + claude.add_server(paths, name, entry, scope, home))
    except Exception:
        if rules:
            claude.set_denied(paths, scope, remove=rules, home=home)
        raise
    if rules:
        applied.steps.append(f"Switched off {len(rules)} tool(s) with deny rules in {target}")
    if subject.env_keys:
        applied.steps.append("It reads these from your environment: " + ", ".join(subject.env_keys)
                             + ". Set them before starting Claude Code.")
    record = claude.load_record(home)
    record["servers"][name] = {
        "scope": scope, "subject": subject.display(), "kind": subject.kind, "entry": entry,
        "denied": rules, "tools": [t["name"] for t in tools], "pins": {t["name"]: _pin(t) for t in tools},
        "verdict": verdict, "installed": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "project": str(paths.project) if paths.project and scope != "user" else None,
    }
    claude.save_record(record, home)
    return applied


def _where(paths: claude.Paths, info: dict) -> claude.Paths:
    """The paths for the project a server was installed in, wherever the command runs from."""
    if info.get("scope") in ("project", "local") and info.get("project"):
        return claude.Paths(paths.config_dir, paths.claude_json, Path(info["project"]))
    return paths


def change_tools(paths: claude.Paths, name: str, keep: list[str], home: Path | None = None) -> Applied:
    """Switch a guardian-installed server's tools on or off again."""
    home = home or guardian_home()
    record = claude.load_record(home)
    info = record["servers"].get(name)
    if not info:
        raise ValueError(f"{name} wasn't installed with AI Guardian, so its tool list isn't known.")
    paths = _where(paths, info)
    wanted = {claude.tool_rule(name, tool) for tool in info["tools"] if tool not in keep}
    old = set(info.get("denied") or [])
    target = claude.set_denied(paths, info["scope"], add=sorted(wanted - old), remove=sorted(old - wanted), home=home)
    info["denied"] = sorted(wanted)
    claude.save_record(record, home)
    return Applied(name, [f"{len(keep)} tool(s) on, {len(wanted)} off ({target})"])


def remove(paths: claude.Paths, name: str, home: Path | None = None) -> Applied:
    home = home or guardian_home()
    record = claude.load_record(home)
    applied = Applied(name)
    info = record["servers"].pop(name, None)
    if info is not None:
        paths = _where(paths, info)
        applied.steps.append(claude.remove_server(paths, name, info["scope"], home))
        if info.get("denied"):
            claude.set_denied(paths, info["scope"], remove=info["denied"], home=home)
            applied.steps.append(f"Removed its {len(info['denied'])} deny rule(s)")
        claude.save_record(record, home)
        return applied
    skill = record["skills"].pop(name, None)
    if skill is not None:
        path = Path(skill["path"])
        if path.exists():
            applied.steps.append(f"Moved {path} to {claude.set_aside(path, home)}")
        claude.save_record(record, home)
        return applied
    matches = [server for server in claude.installed(paths).servers if server["name"] == name]
    if len(matches) > 1:
        raise ValueError(f"There are {len(matches)} servers called {name} ("
                         + ", ".join(m["scope"] for m in matches) + "). Remove it with claude mcp remove --scope <scope>.")
    if matches:
        applied.steps.append(claude.remove_server(paths, name, matches[0]["scope"], home))
        return applied
    raise ValueError(f"Nothing called {name} is installed.")


def install_skills(paths: claude.Paths, root: Path, skills: list[dict], chosen: list[str], origin: str,
                   scope: str = "user", home: Path | None = None) -> Applied:
    home = home or guardian_home()
    record = claude.load_record(home)
    applied = Applied(", ".join(chosen))
    try:
        for skill in skills:
            if skill["name"] not in chosen:
                continue
            source = (root / skill.get("path", ".")).resolve()
            if not source.is_relative_to(root.resolve()):
                raise ValueError(f"Skill {skill['name']} points outside the plugin.")
            target = claude.install_skill(paths, source, skill["name"], origin, scope)
            record["skills"][skill["name"]] = {"path": str(target), "source": origin, "scope": scope,
                                               "installed": time.strftime("%Y-%m-%dT%H:%M:%S")}
            applied.steps.append(f"Skill {skill['name']} copied to {target}")
    finally:
        claude.save_record(record, home)  # what was copied is recorded even if a later skill fails
    if len(chosen) < len([s for s in skills]):
        applied.steps.append("Skills copied this way don't update with the plugin; run guardian add again for a newer version.")
    return applied


# -- tidy --------------------------------------------------------------------------


def read_usage(home: Path) -> dict:
    """{since, tools: {name: last_used}, skills: {name: last_used}} from usage.jsonl."""
    try:
        from ..guard.usage import read_usage as guard_read_usage  # written with the hook's usage log
        return guard_read_usage(home)
    except ImportError:
        pass
    since, tools, skills = None, {}, {}
    for name in ("usage.jsonl.1", "usage.jsonl"):
        try:
            lines = (home / name).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            try:
                row = json.loads(line)
                t = float(row["t"])
            except (ValueError, KeyError, TypeError):
                continue
            since = t if since is None else min(since, t)
            tools[row.get("tool", "")] = max(t, tools.get(row.get("tool", ""), 0))
            if row.get("skill"):
                skills[row["skill"]] = max(t, skills.get(row["skill"], 0))
    return {"since": since, "tools": tools, "skills": skills}


def tidy_suggestions(paths: claude.Paths, days: int = 14, home: Path | None = None, now: float | None = None) -> dict:
    """Servers, tools and skills not used in `days` days, as far as AI Guardian has seen."""
    home = home or guardian_home()
    now = now or time.time()
    usage = read_usage(home)
    since = usage.get("since")
    result: dict = {"tracking_since": since, "days": days, "servers": [], "tools": [], "skills": [], "enough_data": False}
    if since is None:
        return result
    tracked_days = (now - since) / 86400
    result["enough_data"] = tracked_days >= days
    cutoff = now - days * 86400
    used_tools = usage.get("tools", {})
    used_skills = usage.get("skills", {})
    record = claude.load_record(home)
    have = claude.installed(paths)
    for server in have.servers:
        prefix = claude.tool_prefix(server["name"]) + "__"
        last = max((t for name, t in used_tools.items() if name.startswith(prefix)), default=None)
        if last is None or last < cutoff:
            result["servers"].append({"name": server["name"], "scope": server["scope"], "last_used": last})
        else:
            info = record["servers"].get(server["name"])
            if info:
                denied = set(info.get("denied") or [])
                for tool in info.get("tools", []):
                    rule = claude.tool_rule(server["name"], tool)
                    if rule not in denied and used_tools.get(rule, 0) < cutoff:
                        result["tools"].append({"server": server["name"], "tool": tool, "last_used": used_tools.get(rule)})
    for skill in have.skills:
        last = used_skills.get(skill["name"])
        if last is None or last < cutoff:
            result["skills"].append({"name": skill["name"], "path": skill["path"], "last_used": last})
    return result
