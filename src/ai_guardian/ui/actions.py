"""What the page's buttons do: safety checks (as background jobs), installs,
removals, switching tools, and undo. The HTTP side is in server.py."""

from __future__ import annotations

import secrets
import shutil
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from ..guard.config import guardian_home
from ..install import claude, plan
from ..vet.run import _skills, check_subject, clone_repo
from ..vet.subject import parse_subjects

MAX_JOBS = 20
RUNNING_LIMIT = 2


class Problem(Exception):
    """Something the person can fix; the message says how."""


class Jobs:
    def __init__(self) -> None:
        self._jobs: dict[str, dict] = {}
        self._lock = threading.Lock()

    def start(self, text: str, sandbox: bool) -> str:
        try:
            subjects = parse_subjects(text)
        except ValueError as exc:
            raise Problem(str(exc)) from None
        if len(subjects) > 10:
            raise Problem("That's more than 10 servers; check them in smaller groups.")
        with self._lock:
            running = sum(1 for job in self._jobs.values() if job["status"] == "running")
            if running >= RUNNING_LIMIT:
                raise Problem("Two checks are already running. Wait for one to finish.")
            for old in sorted(self._jobs, key=lambda k: self._jobs[k]["started"])[: max(0, len(self._jobs) - MAX_JOBS)]:
                del self._jobs[old]
            job_id = secrets.token_urlsafe(9)
            job = {"id": job_id, "status": "running", "progress": [], "reports": [], "subjects": subjects,
                   "started": time.time(), "error": None, "count": len(subjects)}
            self._jobs[job_id] = job
        threading.Thread(target=self._run, args=(job, sandbox), daemon=True).start()
        return job_id

    def _run(self, job: dict, sandbox: bool) -> None:
        try:
            for index, subject in enumerate(job["subjects"]):
                prefix = f"{subject.display()}: " if job["count"] > 1 else ""
                report = check_subject(subject, sandbox=sandbox,
                                       progress=lambda message: job["progress"].append(prefix + message))
                data = report.to_dict()
                data["index"] = index
                data["installable"] = report.kind in ("npm", "pypi", "docker", "remote", "skill", "plugin", "github")
                data["suggested_name"] = plan.default_name(subject) if report.kind in ("npm", "pypi", "docker", "remote") else ""
                job["reports"].append(data)
            job["status"] = "done"
        except Exception as exc:  # noqa: BLE001 - shown to the person, never a traceback
            job["status"] = "error"
            job["error"] = f"The check stopped unexpectedly ({type(exc).__name__}: {str(exc)[:200]})."

    def view(self, job_id: str) -> dict:
        job = self._jobs.get(job_id)
        if job is None:
            raise Problem("That check isn't known any more. Run it again.")
        return {k: job[k] for k in ("id", "status", "progress", "reports", "error", "count")}

    def subject(self, job_id: str, index: int):
        job = self._jobs.get(job_id)
        if job is None or job["status"] != "done" or not (0 <= index < len(job["subjects"])):
            raise Problem("Check it first, then install from the result.")
        return job["subjects"][index], job["reports"][index]


def install(jobs: Jobs, body: dict, project: Path) -> dict:
    try:
        index = int(body.get("index", 0))
    except (TypeError, ValueError):
        raise Problem("Check it first, then install from the result.") from None
    subject, report = jobs.subject(str(body.get("job", "")), index)
    if report["verdict"] == "dont-install" and not body.get("force"):
        raise Problem("The check found serious problems, so the page won't install it.")
    scope = body.get("scope") or "user"
    if scope not in ("user", "project", "local"):
        raise Problem("Scope must be user, project or local.")
    paths = claude.claude_paths(project=project)
    keep = body.get("keep")
    if not isinstance(keep, list) or not all(isinstance(k, str) for k in keep):
        raise Problem("Choose which tools to keep.")
    try:
        if report["kind"] in ("skill", "plugin", "github"):
            if not keep:
                raise Problem("Choose at least one skill.")
            with _skill_source(subject, report["meta"].get("commit")) as root:
                skills = _skills(root)
                applied = plan.install_skills(paths, root, skills, keep, subject.name,
                                              "user" if scope == "user" else "project")
        else:
            name = str(body.get("name") or plan.default_name(subject)).strip()
            if not name or len(name) > 60 or not all(c.isalnum() or c in "-_" for c in name):
                raise Problem("Use a name with letters, numbers, - and _ only.")
            tools = report["tools"]
            names = {t["name"] for t in tools}
            if set(keep) - names:
                raise Problem("Some chosen tools aren't part of this server.")
            applied = plan.install_server(paths, subject, name, tools, [t for t in keep], scope, report["verdict"])
    except (RuntimeError, ValueError) as exc:
        raise Problem(str(exc)) from None
    return {"name": applied.name, "steps": applied.steps}


@contextmanager
def _skill_source(subject, commit: str | None = None):
    if subject.kind != "github":
        yield Path(subject.name)
        return
    try:
        root, _ = clone_repo(subject.name, commit=commit)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        raise Problem(f"Couldn't download it again to install: {exc}") from None
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def installed_view(project: Path, days: int = plan.UNUSED_DAYS) -> dict:
    paths = claude.claude_paths(project=project)
    have = claude.installed(paths)
    record = claude.load_record()
    usage = plan.read_usage(guardian_home())
    tools_used = usage.get("tools", {})
    servers = []
    for server in have.servers:
        prefix = claude.tool_prefix(server["name"]) + "__"
        info = record["servers"].get(server["name"])
        entry = server["entry"]
        servers.append({
            "name": server["name"], "scope": server["scope"],
            "runs": entry.get("url") or " ".join([str(entry.get("command", ""))] + [str(a) for a in entry.get("args", [])[:4]]),
            "last_used": max((t for n, t in tools_used.items() if n.startswith(prefix)), default=None),
            "tools": [{"name": t, "on": claude.tool_rule(server["name"], t) not in set(info.get("denied") or []),
                       "last_used": tools_used.get(claude.tool_rule(server["name"], t))} for t in info["tools"]] if info else None,
            "verdict": info.get("verdict") if info else None,
        })
    tidy = plan.tidy_suggestions(paths, days=days)
    skills_used = usage.get("skills", {})
    return {
        "servers": servers,
        "skills": [{**s, "last_used": skills_used.get(s["name"])} for s in have.skills],
        "plugins": have.plugins,
        "tracking_since": usage.get("since"),
        "tidy": tidy,
    }


def remove(body: dict, project: Path) -> dict:
    name = str(body.get("name", ""))
    if not name:
        raise Problem("Say what to remove.")
    paths = claude.claude_paths(project=project)
    try:
        if body.get("kind") == "skill":
            for skill in claude.installed(paths).skills:
                if skill["name"] == name:
                    record = claude.load_record()
                    record["skills"].pop(name, None)
                    claude.save_record(record)
                    return {"steps": [f"Moved {skill['path']} to {claude.set_aside(Path(skill['path']))}"]}
            raise Problem(f"No skill called {name}.")
        return {"steps": plan.remove(paths, name).steps}
    except (RuntimeError, ValueError) as exc:
        raise Problem(str(exc)) from None


def set_tools(body: dict, project: Path) -> dict:
    keep = body.get("keep")
    if not isinstance(keep, list):
        raise Problem("Choose which tools to keep.")
    try:
        return {"steps": plan.change_tools(claude.claude_paths(project=project), str(body.get("server", "")), keep).steps}
    except (RuntimeError, ValueError) as exc:
        raise Problem(str(exc)) from None


def undo_list() -> dict:
    try:
        from ..undo.store import list_backups
    except ImportError:
        return {"available": False, "backups": []}
    return {"available": True, "backups": list_backups(guardian_home())}


def undo_restore(body: dict) -> dict:
    try:
        from ..undo.restore import restore
    except ImportError:
        raise Problem("Undo isn't available in this version.") from None
    backup = str(body.get("id", ""))
    if not backup:
        raise Problem("Say which backup to restore.")
    try:
        return restore(guardian_home(), backup, dry_run=bool(body.get("dry_run", True)))
    except (RuntimeError, ValueError, FileNotFoundError) as exc:
        raise Problem(str(exc)) from None
