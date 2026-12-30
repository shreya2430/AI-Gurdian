"""The safety check: from whatever was pasted to a report with a verdict.

check(text) works out what each thing is (subject.py), asks the registries about
it (registry.py), gives it a trial run in the sandbox when Docker is there
(sandbox/), reads its files and its tools (files.py, describe.py), and adds it
all up (findings.py).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Callable

import yaml

from . import registry
from .describe import GROUP_LABELS, compare_tool_lists, group_tool, lint_tools
from .files import scan_files
from .findings import Finding, Report
from .sandbox import analyze, runner
from .subject import PLACEHOLDER, Subject, parse_subjects

Progress = Callable[[str], None]


def check(text: str, *, sandbox: bool = True, offline: bool = False, progress: Progress = lambda m: None) -> list[Report]:
    return [check_subject(subject, sandbox=sandbox, offline=offline, progress=progress) for subject in parse_subjects(text)]


def check_subject(subject: Subject, *, sandbox: bool = True, offline: bool = False, progress: Progress = lambda m: None) -> Report:
    if subject.kind == "package":
        subject = _which_registry(subject, offline)
    report = Report(subject.display(), subject.kind)
    if subject.env_keys:
        report.meta["asks_for"] = subject.env_keys
    if subject.kind in ("npm", "pypi"):
        _package(subject, report, sandbox, offline, progress)
    elif subject.kind == "docker":
        _docker_image(subject, report, sandbox, progress)
    elif subject.kind == "remote":
        progress("Reading the server's address")
        _remote(subject, report)
    elif subject.kind in ("skill", "plugin", "local"):
        progress("Reading every file in the folder")
        _folder(Path(subject.name), subject.kind, report)
    elif subject.kind == "github":
        _github(subject, report, progress)
    else:
        report.add(Finding("check.unknown", "warning", "AI Guardian couldn't tell how this server is started",
                           "Only servers started with npx, uvx, docker or a URL can be checked automatically.", subject.name))
        report.not_checked.append("Everything: the start command wasn't recognised.")
    report.subject = subject.display()
    report.tools = [_tool_row(tool) for tool in report.tools]
    return report


def _which_registry(subject: Subject, offline: bool) -> Subject:
    if offline:
        subject.kind = "npm"
        return subject
    for ecosystem in ("npm", "pypi"):
        url = (f"https://registry.npmjs.org/{subject.name}" if ecosystem == "npm"
               else f"https://pypi.org/pypi/{subject.name}/json")
        found = registry._get(url)
        if found and not found.get("__missing__"):
            subject.kind = ecosystem
            return subject
    subject.kind = "npm"
    return subject


def _package(subject: Subject, report: Report, sandbox: bool, offline: bool, progress: Progress) -> None:
    local_file = bool(subject.tarball)
    if local_file:
        report.not_checked.append("Registry lookups: this is a local package file.")
        offline = True
    if not offline:
        progress(f"Looking up {subject.name} on {'npm' if subject.kind == 'npm' else 'PyPI'} and in the OSV vulnerability database…")
    findings, meta = registry.check_package(subject.name, subject.kind, subject.version, offline=offline)
    for finding in findings:
        report.add(finding)
    report.meta.update(meta)
    if subject.version is None and meta.get("version"):
        subject.version = meta["version"]
    if offline and not local_file:
        report.not_checked.append("Registry and vulnerability lookups (offline mode).")
    else:
        report.checked.append("Registry facts and known vulnerabilities (OSV)")
    if any(f.rule in ("registry.missing",) for f in findings):
        return
    if any(f.rule == "registry.known-malicious" for f in findings):
        report.not_checked.append("Trial run: skipped because the package is known to be malicious.")
        return
    if not sandbox:
        report.not_checked.append("Trial run in the sandbox (switched off).")
        return
    try:
        result = runner.trial(subject, progress)
    except runner.SandboxUnavailable as exc:
        report.not_checked.append(str(exc))
        return
    if not result.ok:
        report.not_checked.append(result.note)
        return
    report.checked.append("Trial run in a locked sandbox: no network, decoy secrets, every file and connection watched")
    for line in result.install_scripts[:6]:
        package, _, rest = line.partition(": ")
        report.add(Finding("files.install-script", "warning" if package == subject.name else "info",
                           "It runs a script when installed" if package == subject.name else "A dependency runs a script when installed",
                           f"{rest[:200]}. Install scripts run with your permissions before you use anything.", package, "static"))
    if result.built_from_source:
        report.add(Finding("registry.builds-from-source", "info", "It's built from source when installed",
                           "There's no ready-made package, so installing it runs its build code on your computer.",
                           subject.name, "registry"))
    if result.scripts:
        declared = [line.split(": ", 2)[2] for line in result.install_scripts if line.count(": ") >= 2]
        for finding in analyze.analyze_run(result.scripts, result.canary, phase="install", expected_scripts=declared):
            report.add(finding)
    if result.source_dir:
        try:
            for finding in scan_files(result.source_dir, kind="package"):
                if finding.rule == "files.install-script" and result.install_scripts:
                    continue  # already reported from the sandbox, with the dependency's name
                report.add(finding)
            report.checked.append("Its source files, read for known attack patterns")
        finally:
            shutil.rmtree(result.source_dir, ignore_errors=True)
    run = result.run
    if run is None:
        report.not_checked.append(result.note or "Its start-up: the sandbox didn't report back.")
        return
    for finding in analyze.analyze_run(run, result.canary):
        report.add(finding)
    tools = run.get("tools") or []
    report.tools = tools
    for finding in lint_tools(tools):
        report.add(finding)
    if run.get("instructions"):
        for finding in lint_tools([{"name": "instructions", "description": run["instructions"]}], server="the server's"):
            if finding.rule != "describe.mentions-other-tools":  # its instructions may name its own tools
                report.add(finding)
    if run.get("tools_later") is not None and tools:
        for finding in compare_tool_lists(tools, run["tools_later"]):
            report.add(finding)
    report.sandbox = {
        "started": bool(run.get("started")),
        "seconds": run.get("seconds"),
        "tools": len(tools),
        "prompts": len(run.get("prompts") or []),
        "resources": len(run.get("resources") or []),
        "contacted": sorted(set(run.get("dns") or []))[:10],
        "log_tail": [line for line in (run.get("stderr") or []) if PLACEHOLDER not in line][-8:],
    }


def _docker_image(subject: Subject, report: Report, sandbox: bool, progress: Progress) -> None:
    """Images bring their own runtime, so we can't trace inside them; we still list
    their tools with the network off and no secrets."""
    report.not_checked.append("Watching files and connections: Docker images run their own system, so only "
                              "their tools and messages are checked.")
    if not sandbox:
        return
    problem = runner.docker_ready()
    if problem:
        report.not_checked.append(problem)
        return
    from .sandbox.monitor import Session

    progress(f"Starting {subject.name} with no network to list its tools…")
    env = []
    for key in subject.env_keys:
        env += ["-e", f"{key}={PLACEHOLDER}"]
    try:
        pull = subprocess.run(["docker", "pull", "-q", subject.name], capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        report.not_checked.append("Its tools: downloading the image took too long.")
        return
    if pull.returncode != 0:
        report.add(Finding("registry.missing", "danger", "That image couldn't be downloaded",
                           (pull.stderr.strip().splitlines() or [""])[-1][:200], subject.name, "registry"))
        return
    proc = subprocess.Popen(["docker", "run", "-i", "--rm", "--network", "none", "--cap-drop", "ALL",
                             "--security-opt", "no-new-privileges", "--memory", "1g", "--pids-limit", "256", *env,
                             subject.name, *subject.args],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        session = Session(proc)
        init = session.request(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                                 "clientInfo": {"name": "ai-guardian", "version": "1"}}, timeout=60)
        tools = []
        if init and isinstance(init.get("result"), dict):
            session.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            reply = session.request(2, "tools/list", {}, timeout=20)
            if reply and isinstance(reply.get("result"), dict):
                tools = reply["result"].get("tools") or []
            report.checked.append("Its tools, listed with the network off")
        else:
            report.not_checked.append("Its tools: it didn't start without real settings.")
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
    report.tools = tools
    for finding in lint_tools(tools):
        report.add(finding)


def _remote(subject: Subject, report: Report) -> None:
    report.not_checked.append("Its code: a remote server runs on someone else's computer. AI Guardian can only check "
                              "who runs it and what its tools say once you connect.")
    url = subject.name.lower()
    if url.startswith("http://") and not any(h in url for h in ("localhost", "127.0.0.1", "[::1]")):
        report.add(Finding("remote.no-encryption", "warning", "It connects without encryption (http://)",
                           "Anyone on the network path can read or change what's sent, including your tokens.", subject.name))
    report.add(Finding("remote.runs-elsewhere", "info", "It runs on someone else's server",
                       "What you send to its tools goes to whoever runs it. Use servers from companies you already trust "
                       "with that data.", subject.name))


def _github(subject: Subject, report: Report, progress: Progress) -> None:
    git = shutil.which("git")
    if not git:
        report.not_checked.append("Its files: git isn't installed.")
        return
    target = tempfile.mkdtemp(prefix="ai-guardian-repo-")
    try:
        progress(f"Downloading {subject.name} (just the files; nothing is run)…")
        done = subprocess.run([git, "clone", "--depth", "1", "--quiet", "--no-recurse-submodules",
                               "-c", "core.hooksPath=/dev/null", subject.name + ".git", target],
                              capture_output=True, text=True, timeout=180,
                              env={"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"})
        if done.returncode != 0:
            report.not_checked.append("Its files: the repository couldn't be downloaded (is it private?).")
            return
        root = Path(target)
        kind = "plugin" if (root / ".claude-plugin").is_dir() else "skill" if list(root.glob("**/SKILL.md"))[:1] else "package"
        _folder(root, kind, report, label=subject.name)
        report.not_checked.append("Trial run: repositories aren't started. Check the published package instead "
                                  "(for example its npx or uvx name) to get a trial run.")
    finally:
        shutil.rmtree(target, ignore_errors=True)


def _folder(root: Path, kind: str, report: Report, label: str | None = None) -> None:
    if not root.is_dir():
        report.add(Finding("check.not-a-folder", "info", "That isn't a folder", "", str(root)))
        return
    for finding in scan_files(root, kind=kind):
        report.add(finding)
    report.checked.append("Every file, read for known attack patterns (nothing was run)")
    report.kind = kind
    if kind == "plugin":
        report.meta["components"] = plugin_components(root)
        report.tools = [{"name": c["name"], "description": c["description"], "kind": c["kind"]}
                        for c in report.meta["components"]]
    elif kind == "skill":
        for skill in _skills(root):
            report.tools.append({"name": skill["name"], "description": skill["description"], "kind": "skill"})
    for skill in report.tools:
        if skill.get("kind") == "skill":
            for finding in lint_tools([{"name": skill["name"], "description": skill["description"]}]):
                report.add(finding)
    report.not_checked.append("Trial run: skills and plugins aren't started; their hooks and scripts were read instead.")


def _skills(root: Path) -> list[dict]:
    skills = []
    for path in sorted(root.glob("**/SKILL.md"))[:200]:
        if path.is_symlink():
            continue
        try:
            text = path.read_text(errors="replace")
            meta = yaml.safe_load(text.split("---", 2)[1]) if text.startswith("---") else {}
        except (OSError, IndexError, yaml.YAMLError):
            meta = {}
        meta = meta if isinstance(meta, dict) else {}
        skills.append({"name": str(meta.get("name") or path.parent.name), "description": str(meta.get("description") or "")[:1024],
                       "path": str(path.parent.relative_to(root)) if path.parent != root else "."})
    return skills


def plugin_components(root: Path) -> list[dict]:
    """Everything a plugin brings: skills, commands, agents, hooks and MCP servers."""
    items = []
    for skill in _skills(root):
        items.append({"kind": "skill", **skill})
    for folder, kind in (("commands", "command"), ("agents", "agent")):
        for path in sorted((root / folder).glob("**/*.md"))[:200] if (root / folder).is_dir() else []:
            text = path.read_text(errors="replace")[:4000]
            description = ""
            if text.startswith("---"):
                try:
                    meta = yaml.safe_load(text.split("---", 2)[1]) or {}
                    description = str(meta.get("description") or "") if isinstance(meta, dict) else ""
                except (yaml.YAMLError, IndexError):
                    pass
            items.append({"kind": kind, "name": path.stem, "description": description[:300],
                          "path": str(path.relative_to(root))})
    for config in (root / "hooks" / "hooks.json", root / ".claude-plugin" / "plugin.json"):
        try:
            data = json.loads(config.read_text())
        except (OSError, ValueError):
            continue
        hooks = data.get("hooks") if isinstance(data, dict) else None
        if isinstance(hooks, dict):
            for event, groups in hooks.items():
                for group in groups if isinstance(groups, list) else []:
                    for hook in (group.get("hooks") if isinstance(group, dict) else None) or []:
                        if isinstance(hook, dict):
                            items.append({"kind": "hook", "name": event, "description": str(hook.get("command", ""))[:200],
                                          "path": str(config.relative_to(root))})
    for config in (root / ".mcp.json",):
        try:
            data = json.loads(config.read_text())
        except (OSError, ValueError):
            continue
        for name, entry in (data.get("mcpServers") or {}).items() if isinstance(data, dict) else []:
            command = " ".join([str(entry.get("command", ""))] + [str(a) for a in entry.get("args") or []]) if isinstance(entry, dict) else ""
            items.append({"kind": "mcp", "name": name, "description": command[:200], "path": ".mcp.json"})
    return items


def _tool_row(tool: dict) -> dict:
    if tool.get("kind") and tool["kind"] != "tool":
        return {"name": str(tool.get("name"))[:120], "description": str(tool.get("description") or "")[:600],
                "kind": tool["kind"], "group": "skill" if tool["kind"] == "skill" else tool["kind"],
                "group_label": tool["kind"].capitalize()}
    group = group_tool(tool)
    return {"name": str(tool.get("name"))[:120], "description": str(tool.get("description") or "")[:600],
            "kind": "tool", "group": group, "group_label": GROUP_LABELS[group]}
