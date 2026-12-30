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
    if subject.note:
        report.add(Finding("registry.resolved", "info", "Which package was checked", subject.note, subject.name, "registry"))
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
            if ecosystem == "npm" and str((found.get("dist-tags") or {}).get("latest", "")).endswith("-security"):
                pypi = registry._get(f"https://pypi.org/pypi/{subject.name}/json")
                if pypi and not pypi.get("__missing__"):
                    subject.kind = "pypi"
                    subject.note = (f"On npm, {subject.name} is a placeholder npm put up after removing malware. "
                                    "The real server of that name is on PyPI, so that's what was checked "
                                    f"(run it with uvx {subject.name}).")
                    return subject
            subject.kind = ecosystem
            return subject
    subject.kind = "npm"
    return subject


def _gap(report: Report, text: str) -> None:
    """Something big wasn't checked: say so, and never call the result "No problems found"."""
    report.not_checked.append(text)
    report.partial.append(text)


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
        _gap(report, "Trial run: skipped because the package is known to be malicious.")
        return
    if not sandbox:
        _gap(report, "Trial run in the sandbox (switched off).")
        return
    try:
        result = runner.trial(subject, progress)
    except runner.SandboxUnavailable as exc:
        _gap(report, str(exc))
        return
    if not result.ok:
        _gap(report, result.note)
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
    if not result.source_dir:
        _gap(report, "Its files: they couldn't be copied out of the sandbox to read (too big, or no files found).")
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
        _gap(report, result.note or "Its start-up: the sandbox didn't report back.")
        return
    for finding in analyze.analyze_run(run, result.canary):
        report.add(finding)
        if finding.rule == "sandbox.did-not-start":
            report.partial.append("It didn't start in the sandbox, so its tools and behaviour weren't seen. "
                                  "Servers that need a real key or address often stop at this point.")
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
    _gap(report, "Watching files and connections: Docker images run their own system, so only "
                              "their tools and messages are checked.")
    if not sandbox:
        return
    problem = runner.docker_ready()
    if problem:
        _gap(report, problem)
        return
    from .sandbox.monitor import Session

    progress(f"Starting {subject.name} with no network to list its tools…")
    env = []
    for key in subject.env_keys:
        env += ["-e", f"{key}={PLACEHOLDER}"]
    try:
        pull = subprocess.run(["docker", "pull", "-q", subject.name], capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        _gap(report, "Its tools: downloading the image took too long.")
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
            _gap(report, "Its tools: it didn't start without real settings.")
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
    _gap(report, "Its code: a remote server runs on someone else's computer. AI Guardian can only check "
                              "who runs it and what its tools say once you connect.")
    url = subject.name.lower()
    if url.startswith("http://") and not any(h in url for h in ("localhost", "127.0.0.1", "[::1]")):
        report.add(Finding("remote.no-encryption", "warning", "It connects without encryption (http://)",
                           "Anyone on the network path can read or change what's sent, including your tokens.", subject.name))
    report.add(Finding("remote.runs-elsewhere", "info", "It runs on someone else's server",
                       "What you send to its tools goes to whoever runs it. Use servers from companies you already trust "
                       "with that data.", subject.name))


GIT_ENV = {"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"}


def clone_repo(url: str, commit: str | None = None) -> tuple[Path, str]:
    """A fresh copy of a repository's files (hooks and submodules off) and the commit it holds.
    With `commit`, that exact commit, so what gets installed is what was checked."""
    git = shutil.which("git")
    if not git:
        raise RuntimeError("git isn't installed.")
    source = url if url.startswith("file://") or url.endswith(".git") else url + ".git"
    target = tempfile.mkdtemp(prefix="ai-guardian-repo-")
    base = [git, "-C", target, "-c", "core.hooksPath=/dev/null"]

    def run(args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(args, capture_output=True, text=True, timeout=180, env=GIT_ENV)
    try:
        if run([git, "clone", "--depth", "1", "--quiet", "--no-recurse-submodules", "-c", "core.hooksPath=/dev/null",
                source, target]).returncode != 0:
            raise RuntimeError("The repository couldn't be downloaded (is it private?).")
        head = run(base + ["rev-parse", "HEAD"]).stdout.strip()
        if commit and head != commit:
            if (run(base + ["fetch", "--depth", "1", "--quiet", "origin", commit]).returncode != 0
                    or run(base + ["checkout", "--quiet", commit]).returncode != 0):
                raise RuntimeError("The repository changed since it was checked, and the checked version "
                                   "can't be downloaded any more. Check it again.")
            head = commit
        return Path(target), head
    except Exception:
        shutil.rmtree(target, ignore_errors=True)
        raise


def _github(subject: Subject, report: Report, progress: Progress) -> None:
    progress(f"Downloading {subject.name} (just the files; nothing is run)…")
    try:
        root, commit = clone_repo(subject.name)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        _gap(report, f"Its files: {exc}")
        return
    try:
        report.meta["commit"] = commit
        kind = "plugin" if (root / ".claude-plugin").is_dir() else "skill" if list(root.glob("**/SKILL.md"))[:1] else "package"
        _folder(root, kind, report, label=subject.name)
        note = ("Trial run: repositories aren't started. Check the published package instead "
                "(for example its npx or uvx name) to get a trial run.")
        if report.kind in ("skill", "plugin"):
            report.not_checked.append(note)
        else:
            _gap(report, note)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _folder(root: Path, kind: str, report: Report, label: str | None = None) -> None:
    if not root.is_dir():
        report.add(Finding("check.not-a-folder", "info", "That isn't a folder", "", str(root)))
        return
    for finding in scan_files(root, kind=kind):
        report.add(finding)
        if finding.rule == "files.not-all-read":
            report.partial.append("Not every file was read: there were too many.")
    report.checked.append("Every file, read for known attack patterns (nothing was run)")
    report.kind = kind
    if kind == "plugin":
        report.meta["components"] = plugin_components(root)
        report.tools = [{"name": c["name"], "description": c["description"], "kind": c["kind"]}
                        for c in report.meta["components"]]
    elif kind == "skill":
        from ..install.claude import SKILL_NAME
        for skill in _skills(root):
            report.tools.append({"name": skill["name"], "description": skill["description"], "kind": "skill"})
            if not SKILL_NAME.fullmatch(str(skill["name"])):
                report.add(Finding("skill.bad-name", "danger", "A skill's name points outside the skills folder",
                                   f"Its name is {str(skill['name'])[:80]!r}. Installed as-is, it would write files "
                                   "somewhere else, such as Claude Code's commands.", skill.get("path", "")))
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
        return {"name": str(tool.get("name"))[:256], "description": str(tool.get("description") or "")[:600],
                "kind": tool["kind"], "group": "skill" if tool["kind"] == "skill" else tool["kind"],
                "group_label": tool["kind"].capitalize()}
    group = group_tool(tool)
    return {"name": str(tool.get("name"))[:256], "description": str(tool.get("description") or "")[:600],
            "kind": "tool", "group": group, "group_label": GROUP_LABELS[group]}
