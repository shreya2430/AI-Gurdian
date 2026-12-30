"""The database guard's commands: guardian explain, dev, strict, log, check, ui.

cli.py adds these to the "guardian" command next to v0.1's review commands.
Each one prints plain words by default and JSON with --json.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import Config, guardian_home, load_config, normalise_pattern, save_config
from .decide import Decision, decide
from .hook import effects_for, evaluate
from .log import read_log
from .shell import inspect_command
from .sql import classify_sql
from .targets import Target, host_target, mcp_target, neon_target, supabase_target

ACTIONS = frozenset({"explain", "dev", "strict", "log", "undo", "check", "ui"})

# A database nobody named: never development, so writes ask.
UNNAMED_TARGET = Target("unknown", "", "your database")
_TARGET_MAKERS = {"host": host_target, "mcp": mcp_target, "supabase": supabase_target, "neon": neon_target}

_CLASS_WORDS = {
    "read": "only reads data",
    "write": "changes data",
    "destructive": "deletes data, or does something that can't be undone",
    "unknown": "AI Guardian can't read it, so it can't tell what it does",
    "unseen": "runs SQL that AI Guardian can't see in full",
    "self": "changes AI Guardian itself",
}
_ACTION_WORDS = {
    "allow": "runs without asking",
    "ask": "Claude Code stops and asks you first",
    "deny": "blocked (strict mode is on); the agent is told to ask you to run it yourself",
    "none": "AI Guardian stays out of the way; Claude Code's own permission rules apply",
}


def add_parsers(sub: Any) -> None:
    p = sub.add_parser("explain", help="Show what AI Guardian would do with some SQL or a shell command")
    p.add_argument("text", nargs="*", help="the SQL or command; give '-' or nothing to read it from stdin")
    p.add_argument("--target", help="the database, written as in the development list, e.g. host:localhost")
    p.add_argument("--json", action="store_true", help="print JSON")

    p = sub.add_parser("dev", help="List or change the databases marked as development")
    p.add_argument("change", nargs="?", choices=["add", "remove", "list"], default="list")
    p.add_argument("pattern", nargs="?", help="host:<name>, mcp:<server>, supabase:<project> or neon:<project>")

    p = sub.add_parser("strict", help="Turn strict mode on or off, or show it")
    p.add_argument("setting", nargs="?", choices=["on", "off", "status"], default="status")

    p = sub.add_parser("log", help="Show AI Guardian's recent decisions")
    p.add_argument("--limit", type=_positive, default=20, help="how many (default 20)")
    p.add_argument("--json", action="store_true", help="print JSON")

    p = sub.add_parser("undo", help="List or restore saved backups")
    p.add_argument("undo_args", nargs="*")
    p.add_argument("--yes", action="store_true", help="restore without asking for confirmation")

    p = sub.add_parser("check", help="Check which database tools Claude Code can reach and whether they're guarded")
    p.add_argument("--project", type=Path, help="the project folder (default: this folder)")
    p.add_argument("--json", action="store_true", help="print JSON")

    p = sub.add_parser("ui", help="Open a local page to check your setup, explain SQL and see decisions")
    p.add_argument("--port", type=int, default=0, help="port to listen on (default: any free port)")
    p.add_argument("--no-open", action="store_true", help="don't open a browser")


def run(args: argparse.Namespace) -> int:
    home = guardian_home()
    return {
        "explain": _explain,
        "dev": _dev,
        "strict": _strict,
        "log": _log,
        "undo": _undo,
        "check": _check,
        "ui": _ui,
    }[args.action](args, home)


# ---------------------------------------------------------------------------
# explain


def explain(text: str, cfg: Config, home: Path, target_key: str | None = None) -> dict[str, Any]:
    """What the hook would do with this SQL or shell command, as plain data.

    Text that parses as SQL is SQL. Otherwise, a command AI Guardian
    recognises (psql, prisma, ...) is decided exactly as the Bash hook would.
    Anything else is SQL that can't be read. Raises ValueError for a bad target.
    """
    target = _parse_target(target_key) if target_key else UNNAMED_TARGET
    result = classify_sql(text)
    if result.cls == "unknown" and inspect_command(text, home) is not None:
        decision, facts = evaluate({"tool_name": "Bash", "tool_input": {"command": text}}, cfg, home)
        return _explained("shell", decision, facts.get("effects") or [], facts.get("target"), cfg, facts)

    effects = effects_for(result, result.cls)
    decision = decide(result.cls, target, cfg, effects=effects, sql=text, source="mcp")
    facts = {"fingerprint": result.fingerprint, "kinds": list(result.kinds)}
    return _explained("sql", decision, effects, target_key and target.key(), cfg, facts)


def _explained(
    kind: str, decision: Decision, effects: list[str], target: str | None, cfg: Config, facts: dict[str, Any]
) -> dict[str, Any]:
    return {
        "kind": kind,
        "cls": decision.cls,
        "action": decision.action,
        "effects": list(effects),
        "target": target,
        "strict": cfg.strict,
        "message": decision.reason,
        "fingerprint": facts.get("fingerprint"),
        "kinds": facts.get("kinds") or [],
        "config_error": cfg.error,
    }


def _explain(args: argparse.Namespace, home: Path) -> int:
    text = " ".join(args.text)
    if not args.text or args.text == ["-"]:
        if sys.stdin is None or sys.stdin.isatty():
            return _usage('give the SQL or command, for example: guardian explain "DROP TABLE users"')
        text = sys.stdin.read()
    if not text.strip():
        return _usage("there's nothing to explain: the SQL or command is empty")
    try:
        data = explain(text, load_config(home), home, args.target)
    except ValueError as exc:
        return _usage(str(exc))
    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return 0
    print(_explain_text(data))
    return 0


def _explain_text(data: dict[str, Any]) -> str:
    if data["action"] == "none":
        return (
            "Not a database command AI Guardian knows.\n"
            f"Decision: none — {_ACTION_WORDS['none']}."
        )
    what = "SQL" if data["kind"] == "sql" else "command"
    lines = [
        f"{data['cls']} {what} — {_CLASS_WORDS.get(data['cls'], '')}",
        f"Decision: {data['action']} — {_ACTION_WORDS[data['action']]}",
    ]
    lines += [f"  · {effect}" for effect in data["effects"] if effect]
    if data["kind"] == "sql" and data["cls"] == "unknown":
        lines.append("If this is a shell command, not SQL: it isn't a database command AI Guardian knows,")
        lines.append("so AI Guardian would stay out of the way.")
    if data["kind"] == "sql" and not data["target"] and data["cls"] in ("write", "unseen"):
        lines.append("On a database you marked as development this would run without asking; check one with --target.")
    if data["config_error"]:
        lines.append(f"Note: {data['config_error']}; AI Guardian is using safe defaults.")
    lines += ["", "What you'd see in Claude Code:"]
    lines += [f"  {line}" for line in data["message"].splitlines()]
    return "\n".join(lines)


def _parse_target(key: str) -> Target:
    kind, ident = normalise_pattern(key).split(":", 1)
    return _TARGET_MAKERS[kind](ident)


# ---------------------------------------------------------------------------
# dev and strict


def _dev(args: argparse.Namespace, home: Path) -> int:
    cfg = load_config(home)
    if args.change == "list":
        if args.pattern:
            return _usage("'guardian dev list' takes nothing after it")
        return _dev_list(cfg)
    if not args.pattern:
        return _usage(f"say which database, for example: guardian dev {args.change} host:localhost")
    try:
        pattern = normalise_pattern(args.pattern)
    except ValueError as exc:
        return _usage(str(exc))
    if cfg.error:
        return _broken_config(cfg)

    if args.change == "add":
        if pattern in cfg.development:
            print(f"{pattern} is already marked as development.")
            return 0
        save_config(replace(cfg, development=(*cfg.development, pattern)), home)
        if pattern.startswith("path:"):
            print(f"Marked {pattern} as a development path: destructive removals there stay quiet.")
            return 0
        print(f"Marked {pattern} as development: writes there run without asking.")
        print("Destructive SQL there still asks first.")
        if any(char in pattern for char in "*?["):
            print(f"Note: {pattern} is a pattern; it covers every database whose name fits it.")
        return 0

    if pattern not in cfg.development:
        print(f"{pattern} isn't in the development list.", file=sys.stderr)
        _dev_list(cfg, stream=sys.stderr)
        return 1
    save_config(replace(cfg, development=tuple(p for p in cfg.development if p != pattern)), home)
    if pattern.startswith("path:"):
        print(f"{pattern} is no longer a quiet development path: destructive removals there ask again.")
        return 0
    print(f"{pattern} is no longer marked as development: writes there ask first again.")
    return 0


def _dev_list(cfg: Config, stream: Any = None) -> int:
    stream = stream or sys.stdout
    if cfg.error:
        print(f"Note: {cfg.error}; AI Guardian is using safe defaults.", file=stream)
    if not cfg.development:
        print("No databases are marked as development, so every write asks first.", file=stream)
        print("Mark one with: guardian dev add host:localhost", file=stream)
        return 0
    if any(pattern.startswith("path:") for pattern in cfg.development):
        print("Marked development targets (database writes run without asking; destructive SQL asks; marked paths stay quiet):", file=stream)
    else:
        print("Marked as development (writes run without asking; destructive SQL still asks):", file=stream)
    for pattern in cfg.development:
        print(f"  {pattern}", file=stream)
    return 0


def _strict(args: argparse.Namespace, home: Path) -> int:
    cfg = load_config(home)
    if args.setting == "status":
        state = "on" if cfg.strict else "off"
        print(f"Strict mode is {state}: {_strict_meaning(cfg.strict)}")
        if cfg.error:
            print(f"Note: {cfg.error}; AI Guardian is using safe defaults.")
        return 0
    if cfg.error:
        return _broken_config(cfg)
    on = args.setting == "on"
    if cfg.strict != on:
        save_config(replace(cfg, strict=on), home)
    print(f"Strict mode is {args.setting}: {_strict_meaning(on)}")
    return 0


def _strict_meaning(on: bool) -> str:
    if on:
        return "destructive SQL on databases not marked as development is blocked."
    return "destructive SQL asks you first."


def _broken_config(cfg: Config) -> int:
    print(
        f"AI Guardian won't change its settings: {cfg.error}. Fix that file or delete it, then try again.",
        file=sys.stderr,
    )
    return 1


# ---------------------------------------------------------------------------
# log


def _undo(args: argparse.Namespace, home: Path) -> int:
    from ai_guardian.undo.restore import restore
    from ai_guardian.undo.store import get_backup, list_backups, prune

    parts = args.undo_args
    if not parts or parts == ["list"]:
        rows = list_backups(home)
        if not rows:
            print("No undo backups.")
            return 0
        for row in rows:
            size = f"{int(row.get('size_bytes', 0)) / 1024:.0f} KB"
            print(f"{row['id']}  {row.get('created', '')}  {row.get('summary', '')}  {size}  {row.get('status', 'saved')}")
        return 0
    if parts == ["clean"]:
        cfg = load_config(home)
        prune(home, keep_days=cfg.undo_keep_days, max_total_mb=cfg.undo_max_total_mb)
        print("Removed old and over-budget undo backups.")
        return 0
    if len(parts) == 2 and parts[0] == "show":
        row = get_backup(home, parts[1])
        if not row:
            print(f"No backup named {parts[1]}", file=sys.stderr)
            return 1
        print(json.dumps(row, indent=2))
        return 0
    if len(parts) != 1:
        return _usage("use guardian undo [list|show <id>|<id>|clean]")
    backup_id = parts[0]
    try:
        preview = restore(home, backup_id, dry_run=True)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print("Restore will:")
    for step in preview["steps"]:
        print(f"- {step}")
    if not args.yes:
        try:
            answer = input("Restore? [y/N] ")
        except EOFError:
            answer = ""
        if answer.strip().lower() not in {"y", "yes"}:
            print("Restore cancelled.")
            return 1
    try:
        result = restore(home, backup_id, dry_run=False)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f"Restore failed: {exc}", file=sys.stderr)
        return 1
    for step in result["steps"]:
        print(step)
    return 0


def _log(args: argparse.Namespace, home: Path) -> int:
    records = read_log(args.limit, home)
    if args.json:
        print(json.dumps(records, indent=2, ensure_ascii=False))
        return 0
    if not records:
        print("No decisions yet. AI Guardian logs each database call it allows, asks about or blocks.")
        return 0
    rows = [("When", "Decision", "What", "Database", "Tool")]
    for record in records:
        tool = str(record.get("tool") or "")
        kinds = record.get("kinds")
        if isinstance(kinds, list) and kinds:
            tool += " (" + ", ".join(str(kind) for kind in kinds[:3]) + ")"
        rows.append(
            (
                _local_time(record.get("ts")),
                str(record.get("action") or ""),
                str(record.get("cls") or ""),
                str(record.get("target") or ""),
                tool,
            )
        )
    widths = [max(len(row[index]) for row in rows) for index in range(4)]
    for row in rows:
        print("  ".join(cell.ljust(width) for cell, width in zip(row[:4], widths)) + "  " + row[4])
    print(f"\nThe log is {home / 'decisions.jsonl'}. It never holds SQL text, only a fingerprint.")
    return 0


def _local_time(value: object) -> str:
    if not isinstance(value, str):
        return ""
    try:
        return datetime.fromisoformat(value).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return value[:19]


# ---------------------------------------------------------------------------
# check and ui (their modules arrive separately)


def _check(args: argparse.Namespace, home: Path) -> int:
    try:
        from ..check import format_text, run_check
    except ImportError:
        print("guardian check isn't available in this build yet.", file=sys.stderr)
        return 1
    report = run_check(project_dir=args.project or Path.cwd(), guardian_home=home)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(format_text(report))
    return 0


def _ui(args: argparse.Namespace, home: Path) -> int:
    try:
        from ..ui.server import serve
    except ImportError:
        print("guardian ui isn't available in this build yet.", file=sys.stderr)
        return 1
    serve(port=args.port, open_browser=not args.no_open)
    return 0


# ---------------------------------------------------------------------------


def _usage(message: str) -> int:
    print(f"guardian: {message}", file=sys.stderr)
    return 2


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


__all__ = ["ACTIONS", "add_parsers", "explain", "run"]
