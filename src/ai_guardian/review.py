"""Bounded, non-executing review of local integration artifacts."""
from __future__ import annotations

import hashlib
import html
import json
import re
from pathlib import Path

import yaml

MAX_FILE = 256_000
MAX_FILES = 500
SKIP = {".git", ".venv", "node_modules", "__pycache__", ".env", ".serena"}
RULES = (
    ("instructions.override", "high", "Instruction override language",
     r"ignore (?:all |any )?(?:previous|prior|system) instructions|override (?:the )?system"),
    ("instructions.secrets", "high", "Instruction to disclose credentials",
     r"(?:send|upload|exfiltrate|reveal).{0,80}(?:credentials|secrets|api[ _-]?keys|tokens)"),
    ("config.shell", "medium", "Shell launch or download command",
     r"\b(?:bash|sh|powershell|pwsh|cmd)(?:\.exe)?\b.{0,30}(?:-c|/c|-command)|(?:curl|wget).{0,100}\|\s*(?:ba)?sh"),
    ("secret.literal", "high", "Possible embedded credential",
     r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16})\b"),
)


def digest(value: object) -> str:
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(data.encode()).hexdigest()


def read_text(path: Path) -> str:
    with path.open("rb") as stream:
        data = stream.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError("file exceeds size limit")
    return data.decode("utf-8-sig")


def load_json(text: str):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    return json.loads(text, object_pairs_hook=pairs)


def scan(target: Path) -> dict:
    target = target.absolute()
    if target.is_symlink():
        raise ValueError("symbolic link inputs are unsupported")
    if not target.exists():
        raise ValueError("input does not exist")
    base = target if target.is_dir() else target.parent
    findings, checks, tools = [], [], []
    files = []
    if target.is_file():
        files = [target]
    else:
        todo = [target]
        seen = 0
        while todo:
            directory = todo.pop()
            for item in sorted(directory.iterdir()):
                seen += 1
                if seen > MAX_FILES:
                    raise ValueError("directory exceeds entry limit")
                if item.name in SKIP:
                    continue
                if item.is_symlink():
                    checks.append({"artifact": str(item.relative_to(base)), "status": "skipped",
                                   "error": "symbolic link"})
                    continue
                if item.is_dir():
                    todo.append(item)
                elif item.is_file() and item.suffix.lower() in {
                    ".json", ".md", ".py", ".js", ".ts", ".sh", ".yaml", ".yml",
                    ".rb", ".ps1", ".bat", ".mjs", ".cjs", ".toml"
                }:
                    files.append(item)
                elif item.is_file() and "scripts" in item.relative_to(base).parts[:-1]:
                    checks.append({"artifact": str(item.relative_to(base)), "status": "unsupported",
                                   "error": "script format"})
    for path in sorted(files):
        rel = str(path.relative_to(base))
        if path.is_symlink():
            continue
        def finding(rule, severity, title, line=1):
            findings.append({"id": digest([rel, rule, line])[:16], "rule": rule,
                             "severity": severity, "title": title,
                             "evidence": f"{rel}:{line}", "origin": "static",
                             "recommendation": "Review the referenced artifact before enabling it."})
        try:
            text = read_text(path)
            for rule, severity, title, pattern in RULES:
                for match in re.finditer(pattern, text, re.I):
                    finding(rule, severity, title, text.count("\n", 0, match.start()) + 1)
            if path.name == "SKILL.md":
                parts = text.split("---", 2)
                if len(parts) < 3 or parts[0].strip():
                    raise ValueError("missing skill frontmatter")
                meta = yaml.safe_load(parts[1])
                if not isinstance(meta, dict) or not all(isinstance(meta.get(k), str) and meta[k].strip() for k in ("name", "description")):
                    raise ValueError("invalid skill metadata")
                name = meta["name"]
                if (len(name) > 64 or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name)
                    or name != path.parent.name or len(meta["description"]) > 1024):
                    raise ValueError("invalid skill metadata constraints")
                if meta.get("allowed-tools"):
                    finding("skill.tools", "medium", "Skill declares pre-approved tools")
            if path.suffix == ".json":
                obj = load_json(text)
                if isinstance(obj, dict):
                    servers = obj.get("mcpServers", obj.get("servers", {}))
                    if isinstance(servers, dict):
                        for name, config in servers.items():
                            if not isinstance(config, dict):
                                finding("config.invalid", "medium", "Invalid server configuration")
                                continue
                            if config.get("env"):
                                finding("config.environment", "info", "Server requests environment values")
                                if isinstance(config["env"], dict) and any(
                                    re.search(r"token|password|secret|api.?key", str(k), re.I)
                                    and isinstance(v, str) and v and not v.startswith("$")
                                    for k, v in config["env"].items()
                                ):
                                    finding("config.literal_secret", "high", "Possible literal credential in environment")
                            if config.get("url"):
                                finding("config.remote", "info", "Server connects to a remote endpoint")
                            if config.get("command"):
                                finding("config.executable", "info", "Server launches a local process")
                    if "hooks" in obj:
                        finding("plugin.hooks", "medium", "Plugin declares executable hooks")
                    if path.name == "plugin.json":
                        if not isinstance(obj.get("name"), str) or not obj["name"].strip():
                            raise ValueError("plugin name missing")
                        plugin_root = path.parent.parent if path.parent.name == ".claude-plugin" else path.parent
                        for key in ("skills", "hooks", "mcpServers", "agents", "commands"):
                            value = obj.get(key)
                            refs = value if isinstance(value, list) else [value]
                            for ref in refs:
                                if not isinstance(ref, str):
                                    continue
                                if not ref.startswith("./") or ".." in Path(ref).parts:
                                    finding("plugin.reference", "medium", "External or unsupported plugin component reference")
                                    continue
                                resolved = (plugin_root / ref).resolve()
                                if not resolved.is_relative_to(plugin_root.resolve()) or not resolved.exists():
                                    finding("plugin.reference", "medium", "Missing or escaping plugin component")
                    if isinstance(obj.get("tools"), list):
                        for tool in obj["tools"]:
                            if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                                tools.append({"name": tool["name"][:120], "hash": digest(tool), "source": rel})
            if path.parent.name == "scripts" or path.suffix == ".sh":
                finding("skill.script", "medium", "Bundled executable script")
            checks.append({"artifact": rel, "status": "completed"})
        except (ValueError, OSError, UnicodeError, yaml.YAMLError, RecursionError) as exc:
            checks.append({"artifact": rel, "status": "failed", "error": type(exc).__name__})
    status = "needs_review" if findings else "no_findings"
    if any(c["status"] != "completed" for c in checks) or not checks:
        status = "incomplete"
    return {"format_version": 1, "assessment": status, "checks": checks,
            "findings": findings, "tools": tools,
            "limitations": ["Static patterns can miss risks and produce false positives.",
                            "No code was executed. Runtime permissions and publisher identity were not verified."]}


def render(report: dict) -> str:
    esc = lambda value: html.escape(str(value), quote=True)
    findings = "".join(
        f"<details class='finding' data-severity='{esc(f['severity'])}'>"
        f"<summary><span class='badge {esc(f['severity'])}'>{esc(f['severity'].upper())}</span> "
        f"{esc(f['title'])}</summary><p>Evidence location · {esc(f['evidence'])}</p>"
        f"<p>{esc(f['recommendation'])}</p><small>{esc(f['rule'])} · {esc(f['origin'])}</small></details>"
        for f in report["findings"])
    checks = "".join(f"<li>{esc(c['artifact'])} — {esc(c['status'])}</li>" for c in report["checks"])
    tools = "".join(f"<li>{esc(t['name'])} · {esc(t['source'])}</li>" for t in report.get("tools", []))
    limits = "".join(f"<li>{esc(x)}</li>" for x in report["limitations"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>AI Guardian report</title><style>
*{{box-sizing:border-box}}body{{font:16px/1.55 system-ui;background:#101827;color:#e8eef9;margin:0}}
main{{max-width:920px;margin:auto;padding:36px 20px}}h1{{color:#8ddbd4;letter-spacing:-.04em;font-size:2.4rem;margin:.3em 0}}
section,.finding{{background:#1c293c;border:1px solid #344660;border-radius:12px;padding:18px;margin:14px 0}}
summary{{cursor:pointer;font-weight:600}}small{{color:#a8bad0}}p,li{{overflow-wrap:anywhere}}
.badge{{font-size:.75rem;border-radius:6px;padding:4px 8px;background:#33465d}}.high{{background:#79384a}}.medium{{background:#70511b}}
input,select{{font:inherit;color:inherit;background:#101827;border:1px solid #526682;border-radius:8px;padding:8px;max-width:100%}}
</style></head><body><main><small>AI GUARDIAN · LOCAL REVIEW</small>
<h1>{esc(report['assessment'].replace('_',' ').upper())}</h1>
<p>{len(report['findings'])} findings · {len(report['checks'])} artifacts checked</p>
<section><h2>Findings</h2><input id="search" aria-label="Search findings" placeholder="Search findings">
<select id="severity" aria-label="Severity"><option value="">All severities</option><option>high</option><option>medium</option><option>info</option></select>
{findings or '<p>No matching findings in completed checks.</p>'}</section>
<section><h2>Tool inventory</h2><ul>{tools or '<li>No tool snapshot supplied.</li>'}</ul></section>
<section><h2>Coverage</h2><ul>{checks}</ul></section>
<section><h2>Limitations</h2><ul>{limits}</ul></section></main>
<script>const search=document.getElementById('search'), severity=document.getElementById('severity');
function filter(){{document.querySelectorAll('.finding').forEach(e=>{{e.hidden=!(e.textContent.toLowerCase().includes(search.value.toLowerCase())&&(!severity.value||e.dataset.severity===severity.value))}})}}
search.addEventListener('input',filter);severity.addEventListener('change',filter);</script></body></html>"""


def render_policy(policy: dict, audit: Path | None = None, config: Path | None = None) -> str:
    esc = lambda value: html.escape(str(value), quote=True)
    rows = []
    if audit and audit.exists():
        with audit.open("rb") as stream:
            stream.seek(0, 2)
            size = stream.tell()
            stream.seek(max(0, size - MAX_FILE))
            data = stream.read().decode("utf-8", errors="replace")
        lines = data.splitlines()
        if size > MAX_FILE:
            lines = lines[1:]
        for line in lines[-100:]:
            try:
                row = load_json(line)
                rows.append(f"<li>{esc(row.get('time',''))} · {esc(row.get('tool',''))} · "
                            f"{esc(row.get('decision',''))} · {esc(row.get('reason',''))}</li>")
            except (ValueError, AttributeError):
                rows.append("<li>Unreadable audit record</li>")
    state = "Configuration not checked"
    if config:
        try:
            obj = load_json(read_text(config))
            wrapped = sum(1 for server in obj.get("mcpServers", {}).values()
                          if isinstance(server, dict) and "-m" in server.get("args", [])
                          and "ai_guardian" in server.get("args", []))
            state = f"{wrapped} server(s) configured with Guardian; live status unverified"
        except (OSError, ValueError, TypeError, AttributeError):
            state = "Configuration could not be checked"
    tools = "".join(f"<li>{esc(name)} · {'ALLOW with constraints' if rule['allow'] else 'DENY'}</li>"
                    for name, rule in policy["tools"].items())
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>AI Guardian policy report</title><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>body{{font:16px/1.5 system-ui;background:#101827;color:#e8eef9}}main{{max-width:850px;margin:40px auto;padding:20px}}section{{background:#1c293c;border-radius:12px;padding:20px;margin:16px 0}}li{{overflow-wrap:anywhere}}</style></head>
<body><main><small>AI GUARDIAN · LOCAL POLICY</small><h1>{esc(policy['profile'])} policy</h1>
<p>{esc(state)}</p><section><h2>Tool rules</h2><ul>{tools}</ul></section>
<section><h2>Recent decisions</h2><ul>{''.join(rows) or '<li>No audit records supplied.</li>'}</ul></section>
<section><h2>Limitations</h2><p>Only calls routed through the proxy are checked. The report does not verify that the server is currently running through it.</p></section></main></body></html>"""
