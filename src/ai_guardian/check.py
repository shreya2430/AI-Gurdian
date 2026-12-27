"""guardian check: the database MCP servers Claude Code can reach, and the
risky settings around them.

It reads configuration files only and never starts a server. Every text it
returns is redacted, so passwords and tokens never reach the output.
(Written by Codex; reviewed and fixed by Claude when it was merged.)
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterator, Literal

from .guard.config import guardian_home as default_guardian_home
from .guard.config import load_config
from .guard.tools import GENERIC_SQL_TOOLS, SPECIFIC_SQL_TOOLS

Severity = Literal["high", "medium", "low", "info"]


@dataclass(frozen=True)
class Finding:
    severity: Severity
    title: str
    detail: str
    fix: str
    server: str | None = None
    location: str | None = None


@dataclass(frozen=True)
class DatabaseServer:
    name: str
    kind: str
    transport: str
    scope: str  # user | local | project | plugin | unknown
    location: str


@dataclass
class CheckReport:
    servers: list[DatabaseServer]
    findings: list[Finding]
    guardian: dict

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# Redaction

_SECRET_WORD = r"(?:password|passwd|pwd|token|api[_-]?key|access[_-]?key|secret)"
_REDACTIONS = (
    (re.compile(r"(?i)(" + _SECRET_WORD + r")(\s*[=:]\s*|%3[dD])([^\s&;,'\"}]+)"), r"\1\2[REDACTED]"),
    (re.compile(r"(://[^:/\s@]+:)([^@/\s]+)(@)"), r"\1[REDACTED]\3"),
    (re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{12,})\b"), "[REDACTED]"),
)
_SECRET_KEY = re.compile(r"(?i)" + _SECRET_WORD)
# "${SUPABASE_TOKEN}" or "$TOKEN": Claude Code fills these in from the environment.
_ENV_REFERENCE = re.compile(r"^\$(?:\{[A-Za-z_][A-Za-z0-9_]*(?::-[^}]*)?\}|[A-Za-z_][A-Za-z0-9_]*)$")


def _redact(value: object) -> str:
    text = str(value)
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def _has_secret(entry: object) -> bool:
    """A password, token or key written into the config itself."""
    if isinstance(entry, dict):
        for key, item in entry.items():
            if (
                _SECRET_KEY.search(str(key))
                and isinstance(item, (str, int))
                and str(item).strip()
                and not _ENV_REFERENCE.match(str(item).strip())
            ):
                return True
            if _has_secret(item):
                return True
        return False
    if isinstance(entry, (list, tuple)):
        return any(_has_secret(item) for item in entry)
    if entry is None:
        return False
    text = str(entry)
    return any(pattern.search(text) and _redact(text) != text for pattern, _ in _REDACTIONS)


# ---------------------------------------------------------------------------
# Recognising database servers

# Order matters: the AWS package name contains "postgres-mcp".
_KIND_PATTERNS = (
    ("supabase", ("@supabase/mcp-server-supabase", "mcp.supabase.com")),
    ("neon", ("mcp.neon.tech", "@neondatabase/mcp-server-neon")),
    ("dbhub", ("@bytebase/dbhub", "bytebase/dbhub")),
    ("aws-postgres", ("awslabs.postgres-mcp-server",)),
    ("postgres-mcp-pro", ("postgres-mcp", "crystaldba/postgres-mcp")),
    ("reference-postgres", ("@modelcontextprotocol/server-postgres", "mcp/postgres")),
    ("prisma", ("mcp.prisma.io",)),
)
KIND_NAMES = {
    "supabase": "Supabase",
    "neon": "Neon",
    "dbhub": "DBHub",
    "aws-postgres": "AWS Postgres MCP server",
    "postgres-mcp-pro": "Postgres MCP Pro",
    "reference-postgres": "archived reference Postgres server",
    "prisma": "Prisma MCP server",
    "toolbox": "MCP Toolbox for Databases",
    "unknown-sql": "database server AI Guardian doesn't know",
}
_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
_READ_ONLY = re.compile(r"(?:^|[\s?&])(?:--)?read[-_]?only(?:\s*[=:]\s*(?:true|1)\b|(?=\s|$))", re.I)


def _walk_strings(value: object) -> Iterator[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _walk_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk_strings(item)
    elif value is not None:
        yield str(value)


def _kind(name: str, entry: dict) -> str | None:
    combined = " ".join([name, *_walk_strings(entry)]).lower()
    for kind, patterns in _KIND_PATTERNS:
        if any(pattern in combined for pattern in patterns):
            return kind
    if re.search(r"(?:^|\s)prisma\s+mcp(?:\s|$)", combined):
        return "prisma"
    if ("genai-toolbox" in combined or "mcp-toolbox" in combined) and "postgres" in combined:
        return "toolbox"
    if re.search(r"(?:postgres|\bpg\b|\bsql\b|supabase|neon|\bdb\b|database)", name, re.I):
        return "unknown-sql"
    return None


def _transport(entry: dict) -> str:
    if any(key in entry for key in ("url", "httpUrl", "endpoint")):
        return "http"
    return "stdio" if entry.get("command") else "unknown"


def _finding(
    severity: Severity, title: str, detail: str, fix: str, server: str | None = None, location: str | None = None
) -> Finding:
    return Finding(
        severity,
        _redact(title),
        _redact(detail),
        _redact(fix),
        _redact(server) if server is not None else None,
        _redact(location) if location is not None else None,
    )


def _analyze_servers(entries: object, location: str, scope: str = "unknown") -> tuple[list[DatabaseServer], list[Finding]]:
    servers: list[DatabaseServer] = []
    findings: list[Finding] = []
    if not isinstance(entries, dict):
        return servers, findings
    for raw_name, raw_entry in entries.items():
        if not isinstance(raw_entry, dict):
            continue
        name = str(raw_name)
        kind = _kind(name, raw_entry)
        if kind is None:
            continue
        safe_name = _redact(name)
        servers.append(DatabaseServer(safe_name, kind, _transport(raw_entry), scope, _redact(location)))
        raw_text = " ".join(_walk_strings(raw_entry)).lower()
        read_only = bool(_READ_ONLY.search(raw_text))

        if kind == "reference-postgres":
            findings.append(_finding(
                "high", "Archived Postgres server can escape read only mode",
                "The archived reference server can run transaction control such as COMMIT and escape its"
                " read only mode.",
                "Replace it with a maintained server and keep AI Guardian enabled.", safe_name, location))
        if _has_secret(raw_entry):
            findings.append(_finding(
                "high", "Secret is stored in the MCP config",
                "A connection password, token, or API key appears inline in this server configuration.",
                "Move the secret to an environment variable and refer to it as ${NAME} in the config.",
                safe_name, location))
        if kind == "postgres-mcp-pro" and re.search(r"--access-mode[=\s]+unrestricted", raw_text):
            findings.append(_finding(
                "medium", "Postgres MCP Pro allows unrestricted access",
                "This server is configured with unrestricted access mode, so it runs any SQL it's given.",
                "Use --access-mode=restricted when the agent only needs to read, and keep AI Guardian enabled.",
                safe_name, location))
        if kind == "supabase" and re.search(r"skip[-_]?(?:elicitations?|confirmations?)|confirm(?:ations)?=false", raw_text):
            findings.append(_finding(
                "medium", "Supabase confirmations are disabled",
                "This Supabase server appears to skip its built in confirmation prompts.",
                "Turn confirmations back on and keep AI Guardian enabled.", safe_name, location))
        if kind == "supabase" and not read_only:
            findings.append(_finding(
                "info", "Supabase writes are possible",
                "This server is not configured as read only, so it may accept database writes;"
                " AI Guardian asks before changes.",
                "Use read only mode when the server only needs to inspect data.", safe_name, location))
        if kind == "dbhub" and not read_only:
            findings.append(_finding(
                "info", "DBHub writes may be possible", "This DBHub server does not appear to enable readonly mode.",
                "Enable DBHub readonly mode when writes are not needed.", safe_name, location))
        if kind == "unknown-sql":
            findings.append(_finding(
                "info", "AI Guardian may not recognise this server's SQL tool",
                "AI Guardian checks SQL tools named execute_sql, run_sql, query and similar. If this server's"
                " SQL tool has another name, AI Guardian can't see the SQL it runs.",
                'Add the tool to ~/.ai-guardian/config.toml: [[sql_tools]] tool = "mcp__<server>__<tool>"'
                ' argument = "<the argument that holds the SQL>".',
                safe_name, location))
    return servers, findings


def _server_map(config: object) -> dict | None:
    """A {name: {command|url...}} map, as plugins' .mcp.json files use."""
    if isinstance(config, dict) and config and all(
        isinstance(entry, dict) and any(key in entry for key in ("command", "url", "httpUrl", "endpoint"))
        for entry in config.values()
    ):
        return config
    return None


def _extract_server_groups(config: object) -> list[tuple[dict, str]]:
    """(servers, where) pairs from the config shapes people paste or keep."""
    groups: list[tuple[dict, str]] = []
    if not isinstance(config, dict):
        return groups
    for key in ("mcpServers", "servers"):
        if isinstance(config.get(key), dict):
            groups.append((config[key], key))
    projects = config.get("projects")
    if isinstance(projects, dict):
        for path, project in projects.items():
            if isinstance(project, dict) and isinstance(project.get("mcpServers"), dict):
                groups.append((project["mcpServers"], f"projects/{path}/mcpServers"))
    if not groups:
        if any(key in config for key in ("command", "url", "httpUrl", "endpoint")):
            groups.append(({str(config.get("name") or "pasted server"): config}, "server"))
        elif _server_map(config) is not None:
            groups.append((config, "servers"))
    return groups


def analyze_mcp_config(config: dict, location: str = "<pasted>") -> tuple[list[DatabaseServer], list[Finding]]:
    """Analyze common MCP config shapes without starting any server."""
    servers: list[DatabaseServer] = []
    findings: list[Finding] = []
    for entries, sublocation in _extract_server_groups(config):
        group_servers, group_findings = _analyze_servers(entries, f"{location}:{sublocation}")
        servers.extend(group_servers)
        findings.extend(group_findings)
    findings.sort(key=lambda item: _SEVERITY_ORDER[item.severity])
    return servers, findings


# ---------------------------------------------------------------------------
# The setup on this machine


def _read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _allow_rules(settings: dict) -> list[str]:
    permissions = settings.get("permissions", {})
    allow = permissions.get("allow", []) if isinstance(permissions, dict) else []
    return [str(item) for item in allow] if isinstance(allow, list) else []


def _allows_sql(rule: str, server: str) -> bool:
    """Whether an allow rule lets this server's SQL tool run without asking."""
    prefix = "mcp__" + re.sub(r"[^A-Za-z0-9_-]", "_", server)
    if rule.lower() in (prefix.lower(), prefix.lower() + "__*"):
        return True
    if not rule.lower().startswith(prefix.lower() + "__"):
        return False
    tool = rule[len(prefix) + 2:].lower()
    return tool in SPECIFIC_SQL_TOOLS or tool in GENERIC_SQL_TOOLS or tool.startswith("execute_sql_")


def _plugin_files(config_dir: Path) -> list[Path]:
    """Each cached plugin's .mcp.json, newest version only (marketplace/plugin/version/.mcp.json)."""
    cache = config_dir / "plugins" / "cache"
    newest: dict[Path, Path] = {}
    try:
        for path in cache.glob("*/*/*/.mcp.json"):
            plugin = path.parent.parent
            if plugin not in newest or path.stat().st_mtime > newest[plugin].stat().st_mtime:
                newest[plugin] = path
    except OSError:
        return []
    return sorted(newest.values())


def _runtime_ok(config_dir: Path, home: Path) -> bool:
    if os.environ.get("AI_GUARDIAN_PLUGIN_ROOT"):
        return True  # bin/guardian only starts from a ready runtime
    try:
        runtime = Path((home / "runtime-path").read_text(encoding="utf-8").strip())
        if runtime.parts and (runtime / "bin" / "python").exists():
            return True
    except OSError:
        pass
    data = config_dir / "plugins" / "data"
    return data.is_dir() and any(data.glob("ai-guardian*/runtime/bin/python"))


def _same_path(first: str, second: Path) -> bool:
    try:
        return Path(first).expanduser().resolve() == second
    except (OSError, RuntimeError, ValueError):
        return False


def run_check(
    config_dir: Path | None = None, project_dir: Path | None = None, guardian_home: Path | None = None
) -> CheckReport:
    env_config = os.environ.get("CLAUDE_CONFIG_DIR")
    if config_dir is not None or env_config:
        config_dir = Path(config_dir or env_config or "").expanduser()
        claude_json = config_dir / ".claude.json"
    else:
        config_dir = Path.home() / ".claude"
        claude_json = Path.home() / ".claude.json"
    project = Path(project_dir).expanduser().resolve() if project_dir else None
    home = Path(guardian_home).expanduser() if guardian_home else default_guardian_home()

    servers: list[DatabaseServer] = []
    findings: list[Finding] = []

    user_config = _read_json(claude_json)
    for entries, where in _extract_server_groups(user_config):
        if where.startswith("projects/"):
            path = where[len("projects/"):-len("/mcpServers")]
            if project is not None and not _same_path(path, project):
                continue
            scope = "local"
        else:
            scope = "user"
        found, items = _analyze_servers(entries, f"{claude_json}:{where}", scope)
        servers.extend(found)
        findings.extend(items)
    if project is not None:
        path = project / ".mcp.json"
        data = _read_json(path)
        found, items = _analyze_servers(data.get("mcpServers", _server_map(data) or {}), str(path), "project")
        servers.extend(found)
        findings.extend(items)
    for path in _plugin_files(config_dir):
        data = _read_json(path)
        found, items = _analyze_servers(data.get("mcpServers", _server_map(data) or {}), str(path), "plugin")
        servers.extend(found)
        findings.extend(items)
    servers = list(dict.fromkeys(servers))

    settings_paths = [config_dir / "settings.json", config_dir / "settings.local.json"]
    if project is not None:
        settings_paths += [project / ".claude" / "settings.json", project / ".claude" / "settings.local.json"]
    settings = [(path, _read_json(path)) for path in settings_paths]
    installed = bool(os.environ.get("AI_GUARDIAN_PLUGIN_ROOT")) or any(
        isinstance(data.get("enabledPlugins"), dict)
        and any(str(key).startswith("ai-guardian@") and value is True for key, value in data["enabledPlugins"].items())
        for _, data in settings
    )
    runtime_ok = _runtime_ok(config_dir, home)

    if not installed:
        # With AI Guardian on, its ask still comes first (spec 5), so these rules are fine then.
        for path, data in settings:
            for rule in _allow_rules(data):
                for server in servers:
                    if _allows_sql(rule, server.name):
                        findings.append(_finding(
                            "medium", "SQL tool is always allowed",
                            f"The allow rule {rule} lets the agent run any SQL on this server without asking,"
                            " including changes and deletes.",
                            "Install AI Guardian, which asks before changes even with this rule, or remove the rule.",
                            server.name, str(path)))
        if servers:
            findings.append(_finding(
                "high", "AI Guardian is not installed",
                "Database MCP servers are configured, but AI Guardian is not enabled in Claude Code.",
                "Install and enable AI Guardian to review database changes."))
    elif not runtime_ok:
        findings.append(_finding(
            "medium", "AI Guardian runtime is not ready",
            "AI Guardian is enabled, but its Python runtime was not found.",
            "Start Claude Code and let AI Guardian finish setting up its runtime, or run /ai-guardian:check."))

    cfg = load_config(home)
    if cfg.error:
        findings.append(_finding(
            "medium", "AI Guardian's settings can't be read",
            f"{cfg.error}. AI Guardian is using safe defaults until it's fixed.",
            "Fix the file or delete it; guardian dev and guardian strict write a fresh one."))
    if not cfg.development:
        findings.append(_finding(
            "info", "No development databases are marked",
            "Every write asks first. Marking your development database lets routine writes there run"
            " without asking; destructive SQL still asks.",
            "Run guardian dev add host:localhost, or the name of your development database."))

    findings = list(dict.fromkeys(findings))
    findings.sort(key=lambda item: _SEVERITY_ORDER[item.severity])
    return CheckReport(
        servers,
        findings,
        {
            "installed": installed,
            "runtime_ok": runtime_ok,
            "development": [_redact(pattern) for pattern in cfg.development],
            "strict": cfg.strict,
            "config_error": _redact(cfg.error) if cfg.error else None,
        },
    )


# ---------------------------------------------------------------------------
# Plain-words report


def _short(location: str) -> str:
    home = str(Path.home())
    return "~" + location[len(home):] if home not in ("", "/") and location.startswith(home) else location


SCOPE_WORDS = {
    "user": "your user settings",
    "local": "this project, private to you",
    "project": "this project's .mcp.json",
    "plugin": "a plugin",
    "unknown": "pasted config",
}


def format_text(report: CheckReport) -> str:
    g = report.guardian
    lines = ["AI Guardian setup check", ""]
    if g.get("installed"):
        state = "installed and ready" if g.get("runtime_ok") else "installed, but still setting up"
        lines.append(f"AI Guardian: {state}. Strict mode is {'on' if g.get('strict') else 'off'}.")
    else:
        lines.append("AI Guardian: not installed in Claude Code.")
    development = g.get("development") or []
    lines.append(
        "Development databases: " + (", ".join(development) if development else "none marked, so every write asks first.")
    )
    lines.append("")

    if report.servers:
        lines.append(f"Database MCP servers ({len(report.servers)}):")
        width = max(len(server.name) for server in report.servers)
        for server in report.servers:
            where = "remote" if server.transport == "http" else "local" if server.transport == "stdio" else "?"
            lines.append(
                f"  {server.name.ljust(width)}  {KIND_NAMES.get(server.kind, server.kind)}, {where},"
                f" from {SCOPE_WORDS.get(server.scope, server.scope)}"
            )
    else:
        lines.append("No database MCP servers found.")
    lines.append("")

    if not report.findings:
        lines.append("No problems found.")
        return "\n".join(lines)
    lines.append(f"Findings ({len(report.findings)}):")
    for finding in report.findings:
        about = f"  [{finding.server}]" if finding.server else ""
        lines.append(f"  {finding.severity.upper():<6}  {finding.title}{about}")
        lines.append(f"          {finding.detail}")
        lines.append(f"          Fix: {finding.fix}")
        if finding.location:
            lines.append(f"          Where: {_short(finding.location)}")
    return "\n".join(lines)


__all__ = [
    "CheckReport", "DatabaseServer", "Finding", "KIND_NAMES", "SCOPE_WORDS", "analyze_mcp_config", "format_text",
    "run_check",
]
