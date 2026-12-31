"""`guardian add`, `guardian remove`, `guardian tools`, `guardian tidy`."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from ..guard.config import guardian_home
from ..vet.commands import render_text
from ..vet.describe import GROUP_LABELS, GROUPS
from ..vet.run import _skills, check_subject, clone_repo
from ..vet.subject import parse_subjects
from . import claude, plan

ACTIONS = frozenset({"add", "remove", "tools", "tidy"})


def add_parsers(sub: Any) -> None:
    p = sub.add_parser("add", help="Check an MCP server, skill or plugin, then install only the parts you need")
    p.add_argument("thing", nargs="+", help="package name, command, link or folder (as for guardian vet)")
    p.add_argument("--name", help="what to call the server in Claude Code")
    p.add_argument("--scope", choices=["user", "project", "local"], default="user",
                   help="user: every project (default); project: this project's .mcp.json; local: this project, just you")
    p.add_argument("--only", help="comma-separated tool or skill names to keep")
    p.add_argument("--preset", choices=sorted(plan.PRESETS), help="which tools to keep: read-only, no-delete or all")
    p.add_argument("--yes", action="store_true", help="don't ask before changing anything")
    p.add_argument("--force", action="store_true", help="install even when the check says don't")
    p.add_argument("--no-sandbox", action="store_true", help="skip the trial run")
    p.add_argument("--offline", action="store_true", help="don't look anything up online")

    p = sub.add_parser("remove", help="Remove a server or skill (and undo what guardian add changed)")
    p.add_argument("name")
    p.add_argument("--yes", action="store_true")

    p = sub.add_parser("tools", help="List what's installed, or switch a server's tools on and off")
    p.add_argument("server", nargs="?", help="a server installed with guardian add")
    p.add_argument("--only", help="comma-separated tools to keep on")
    p.add_argument("--preset", choices=sorted(plan.PRESETS))
    p.add_argument("--yes", action="store_true")

    p = sub.add_parser("tidy", help="Suggest removing MCP servers, tools and skills you haven't used")
    p.add_argument("--days", type=int, default=plan.UNUSED_DAYS, help=f"unused for this many days (default {plan.UNUSED_DAYS})")
    p.add_argument("--yes", action="store_true", help="remove everything suggested without asking each time")


def run(args: argparse.Namespace) -> int:
    paths = claude.claude_paths(project=Path.cwd())
    return {"add": _add, "remove": _remove, "tools": _tools, "tidy": _tidy}[args.action](args, paths)


def _ask(question: str, default: bool = False, yes: bool = False) -> bool:
    if yes:
        return True
    if not sys.stdin.isatty():
        print(f"{question} (no terminal to ask in; use --yes)")
        return False
    answer = input(f"{question} [{'Y/n' if default else 'y/N'}] ").strip().lower()
    return default if not answer else answer in ("y", "yes")


def _pick(items: list[dict], suggested: str, current: list[str] | None = None) -> list[str] | None:
    """Ask which tools or skills to keep. Returns names, or None to cancel.

    With current, Enter keeps what is on now instead of the suggestion."""
    if not sys.stdin.isatty():
        return [i["name"] for i in items] if suggested == "all" else plan.choose(items, suggested)[0]
    print("\nWhich should it have? Type one of:")
    if current is not None:
        print(f"  Enter          keep it as it is ({len(current)} of {len(items)} on)")
    else:
        print("  Enter          " + plan.PRESET_LABELS.get(suggested, suggested) + " (suggested)")
    for key, label in plan.PRESET_LABELS.items():
        print(f"  {key:<14} {label}")
    print("  numbers        e.g. 1,3-5")
    print("  or say what you need, e.g. \"I only query data\"; or q to cancel")
    answer = input("> ").strip()
    if answer.lower() in ("q", "quit", "cancel"):
        return None
    if not answer and current is not None:
        return list(current)
    if not answer:
        return plan.choose(items, suggested)[0] if items and "group" in items[0] else [i["name"] for i in items]
    if answer in plan.PRESETS:
        return plan.choose(items, answer)[0]
    if all(part.strip().replace("-", "").isdigit() for part in answer.split(",")):
        chosen = []
        for part in answer.split(","):
            low, _, high = part.strip().partition("-")
            for number in range(int(low), int(high or low) + 1):
                if 1 <= number <= len(items):
                    chosen.append(items[number - 1]["name"])
        return chosen
    preset = plan.preset_for(answer)
    print(f"  → {plan.PRESET_LABELS[preset]}")
    return plan.choose(items, preset)[0]


def _list(items: list[dict]) -> None:
    order = {g: i for i, g in enumerate(GROUPS)}
    for number, item in enumerate(items, 1):
        label = item.get("group_label") or GROUP_LABELS.get(item.get("group", ""), "")
        description = " ".join((item.get("description") or "").split())[:70]
        print(f"  {number:>3}. {item['name']:<32} {label:<22} {description}")
    _ = order


def _add(args: argparse.Namespace, paths: claude.Paths) -> int:
    text = " ".join(args.thing)
    try:
        subjects = parse_subjects(text)
    except ValueError as exc:
        print(f"guardian add: {exc}", file=sys.stderr)
        return 2
    if len(subjects) > 1:
        print("guardian add takes one server at a time; that has several. Use guardian vet to check them all.", file=sys.stderr)
        return 2
    subject = subjects[0]
    report = check_subject(subject, sandbox=not args.no_sandbox, offline=args.offline,
                           progress=lambda m: print(f"  … {m}", file=sys.stderr))
    print(render_text(report))
    verdict = report.verdict()[0]
    if verdict == "dont-install" and not args.force:
        print("\nNot installed. If you're sure, run it again with --force.")
        return 3
    if verdict == "review" and not _ask("\nInstall it anyway?", yes=args.yes):
        print("Not installed.")
        return 1
    if report.kind in ("skill", "plugin"):
        return _add_skills(args, paths, subject, report)
    if report.kind not in ("npm", "pypi", "docker", "remote"):
        print(f"\nAI Guardian can't install a {report.kind} server automatically.", file=sys.stderr)
        return 2
    tools = report.tools
    if not tools and (args.only or (args.preset and args.preset != "all")):
        print("\nAI Guardian couldn't list this server's tools (the locked-box run was skipped or the server "
              "didn't start), so it can't switch any tools off. Not installed.\n"
              "Run the check with Docker so the tools can be listed, or install with --preset all "
              "if you accept every tool.", file=sys.stderr)
        return 2
    suggested = "no-delete" if any(t.get("group") in ("destructive", "runs-commands") for t in tools) else "all"
    if args.only:
        keep = plan.choose(tools, only=args.only.split(","))[0]
    elif args.preset:
        keep = plan.choose(tools, args.preset)[0]
    elif tools:
        print(f"\nIt has {len(tools)} tools:")
        _list(tools)
        keep = _pick(tools, suggested)
        if keep is None:
            print("Not installed.")
            return 1
    else:
        keep = []
    name = args.name or plan.default_name(subject)
    entry = plan.server_entry(subject)
    print(f"\nAbout to add MCP server “{name}” ({args.scope} scope): {entry.get('command', entry.get('url'))} "
          + " ".join(entry.get("args", [])))
    if tools:
        print(f"  {len(keep)} of {len(tools)} tools on" + (f"; switched off: {', '.join(n for n in (t['name'] for t in tools) if n not in keep)}" if len(keep) < len(tools) else ""))
    if not _ask("Go ahead?", default=True, yes=args.yes):
        print("Not installed.")
        return 1
    try:
        applied = plan.install_server(paths, subject, name, tools, keep, args.scope, verdict)
    except (RuntimeError, ValueError) as exc:
        print(f"guardian add: {exc}", file=sys.stderr)
        return 1
    print("\nDone:")
    for step in applied.steps:
        print("  ✓ " + step)
    print(f"Restart Claude Code to use it. To undo: guardian remove {name}")
    return 0


def _add_skills(args: argparse.Namespace, paths: claude.Paths, subject, report) -> int:
    root, temp = Path(subject.name), None
    if subject.kind == "github":
        try:
            root, _ = clone_repo(subject.name, commit=report.meta.get("commit"))
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            print(f"Couldn't download it again to install: {exc}", file=sys.stderr)
            return 1
        temp = str(root)
    try:
        skills = _skills(root)
        if not skills:
            print("\nThere are no skills in it to install. To install the whole plugin, use claude plugin install.")
            return 1
        items = [{"name": s["name"], "description": s["description"], "path": s["path"]} for s in skills]
        if args.only:
            chosen = [n.strip() for n in args.only.split(",")]
        elif len(items) == 1:
            chosen = [items[0]["name"]]
        else:
            print(f"\nIt has {len(items)} skills:")
            _list(items)
            chosen = _pick(items, "all")
            if chosen is None:
                print("Not installed.")
                return 1
        if not _ask(f"Copy {len(chosen)} skill(s) into {paths.user_skills}?", default=True, yes=args.yes):
            print("Not installed.")
            return 1
        try:
            applied = plan.install_skills(paths, root, skills, chosen, subject.name,
                                          "user" if args.scope == "user" else "project")
        except (RuntimeError, ValueError) as exc:
            print(f"guardian add: {exc}", file=sys.stderr)
            return 1
        print("\nDone:")
        for step in applied.steps:
            print("  ✓ " + step)
        return 0
    finally:
        if temp:
            shutil.rmtree(temp, ignore_errors=True)


def _remove(args: argparse.Namespace, paths: claude.Paths) -> int:
    if not _ask(f"Remove {args.name}?", default=True, yes=args.yes):
        return 1
    try:
        applied = plan.remove(paths, args.name)
    except (RuntimeError, ValueError) as exc:
        print(f"guardian remove: {exc}", file=sys.stderr)
        return 1
    for step in applied.steps:
        print("  ✓ " + step)
    return 0


def _tools(args: argparse.Namespace, paths: claude.Paths) -> int:
    record = claude.load_record()
    if not args.server:
        have = claude.installed(paths)
        print(f"MCP servers ({len(have.servers)}):")
        for server in have.servers:
            info = record["servers"].get(server["name"])
            extra = f"  {len(info['tools']) - len(info['denied'])}/{len(info['tools'])} tools on" if info else ""
            print(f"  {server['name']:<24} {server['scope']:<8}{extra}")
        print(f"\nSkills ({len(have.skills)}):")
        for skill in have.skills:
            print(f"  {skill['name']:<24} {skill['scope']:<8} {skill['description'][:60]}")
        print(f"\nPlugins ({len(have.plugins)}):")
        for plugin in have.plugins:
            print(f"  {plugin['id']:<40} {'on' if plugin['enabled'] else 'off'}")
        return 0
    info = record["servers"].get(args.server)
    if not info:
        print(f"{args.server} wasn't installed with guardian add, so its tools aren't known. "
              f"Remove and add it again with guardian add to choose its tools.", file=sys.stderr)
        return 1
    denied = set(info.get("denied") or [])
    items = [{"name": t, "group": "other", "description": "off" if claude.tool_rule(args.server, t) in denied else "on"}
             for t in info["tools"]]
    if args.only:
        keep = [t.strip() for t in args.only.split(",")]
    elif args.preset:
        print("Presets need the tools' risk groups; use --only with tool names, or guardian add again.", file=sys.stderr)
        return 2
    else:
        _list(items)
        current = [i["name"] for i in items if i["description"] == "on"]
        if not sys.stdin.isatty():
            print(f"\nTo change them: guardian tools {args.server} --only tool1,tool2")
            return 0
        keep = _pick(items, "all", current=current)
        if keep is None:
            return 1
        if sorted(keep) == sorted(current):
            print("No change.")
            return 0
    applied = plan.change_tools(paths, args.server, keep)
    for step in applied.steps:
        print("  ✓ " + step)
    print("Restart Claude Code for the change to take effect.")
    return 0


def _tidy(args: argparse.Namespace, paths: claude.Paths) -> int:
    tidy = plan.tidy_suggestions(paths, days=args.days)
    if tidy["tracking_since"] is None:
        print("AI Guardian hasn't seen any tool use yet. It notes which MCP tools and skills Claude uses "
              "(names only); check back after a month of work.")
        return 0
    days_seen = int((time.time() - tidy["tracking_since"]) / 86400)
    print(f"AI Guardian has been watching which tools Claude uses for {days_seen} day{'' if days_seen == 1 else 's'}.")
    if not tidy["enough_data"]:
        print(f"That's less than {args.days} days, so these may just not have come up yet.")
    if not (tidy["servers"] or tidy["tools"] or tidy["skills"]):
        print("Everything installed has been used recently. Nothing to tidy.")
        return 0
    changed = 0
    for server in tidy["servers"]:
        if _ask(f"MCP server “{server['name']}” hasn't been used in {args.days} days. Remove it?", yes=args.yes):
            for step in plan.remove(paths, server["name"]).steps:
                print("  ✓ " + step)
            changed += 1
    by_server: dict[str, list[str]] = {}
    for tool in tidy["tools"]:
        by_server.setdefault(tool["server"], []).append(tool["tool"])
    record = claude.load_record()
    for server, unused in by_server.items():
        if _ask(f"“{server}” has {len(unused)} tool(s) Claude hasn't used ({', '.join(unused[:6])}). Switch them off?", yes=args.yes):
            info = record["servers"][server]
            denied = {r.rsplit("__", 1)[-1] for r in info.get("denied") or []}
            keep = [t for t in info["tools"] if t not in denied and t not in unused]
            for step in plan.change_tools(paths, server, keep).steps:
                print("  ✓ " + step)
            changed += 1
    for skill in tidy["skills"]:
        if _ask(f"Skill “{skill['name']}” hasn't been used in {args.days} days. Set it aside (you can put it back)?", yes=args.yes):
            print("  ✓ Moved to " + str(claude.set_aside(Path(skill["path"]))))
            changed += 1
    print(f"\n{changed} change(s). Restart Claude Code for them to take effect." if changed else "\nNothing changed.")
    return 0
