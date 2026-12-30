"""`guardian vet`: is this MCP server, skill or plugin safe to install?"""

from __future__ import annotations

import argparse
import json
import sys
import textwrap
from typing import Any

from .describe import GROUP_LABELS, GROUPS
from .findings import Report
from .run import check

ACTIONS = frozenset({"vet"})
MARK = {"danger": "✗", "warning": "!", "info": "·"}
VERDICT_MARK = {"dont-install": "✗", "review": "!", "looks-ok": "✓"}


def add_parsers(sub: Any) -> None:
    p = sub.add_parser("vet", help="Check whether an MCP server, skill or plugin is safe to install",
                       description="Check an MCP server, skill or plugin before you install it. Give a package name "
                       "(npm:name, pypi:name), a command (npx -y name, uvx name, docker run image), a link, a folder, "
                       "or '-' to paste an MCP config.")
    p.add_argument("thing", nargs="*", help="what to check; '-' or nothing reads it from stdin")
    p.add_argument("--no-sandbox", action="store_true", help="don't start it in the sandbox (no Docker needed)")
    p.add_argument("--offline", action="store_true", help="don't look anything up online")
    p.add_argument("--json", action="store_true", help="print JSON")


def run(args: argparse.Namespace) -> int:
    text = " ".join(args.thing).strip()
    if not text or text == "-":
        text = sys.stdin.read()
    progress = (lambda message: None) if args.json else (lambda message: print(f"  … {message}", file=sys.stderr))
    try:
        reports = check(text, sandbox=not args.no_sandbox, offline=args.offline, progress=progress)
    except ValueError as exc:
        print(f"guardian vet: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps([r.to_dict() for r in reports], indent=2))
    else:
        print("\n\n".join(render_text(r) for r in reports))
    worst = max((r.verdict()[0] for r in reports), key=["looks-ok", "review", "dont-install"].index)
    return {"looks-ok": 0, "review": 1, "dont-install": 3}[worst]


def render_text(report: Report) -> str:
    data = report.to_dict()
    lines = [f"{VERDICT_MARK[data['verdict']]} {data['verdict_label']}: {data['subject']}"]
    meta = data["meta"]
    facts = []
    if meta.get("publishers"):
        facts.append("published by " + ", ".join(meta["publishers"][:2]))
    if meta.get("created_days") is not None:
        facts.append(f"first published {_ago(meta['created_days'])}")
    if meta.get("weekly_downloads") is not None:
        facts.append(f"{meta['weekly_downloads']:,} downloads last week")
    if facts:
        lines.append("  " + "; ".join(facts))
    if data["findings"]:
        lines.append("")
        for finding in data["findings"]:
            lines.append(f"  {MARK[finding['severity']]} {finding['title']}" + (f"  [{finding['where']}]" if finding["where"] else ""))
            if finding["detail"]:
                lines += ["      " + line for line in textwrap.wrap(finding["detail"], 92)]
    if data["tools"]:
        lines.append("")
        lines.append(f"  What it brings ({len(data['tools'])}):")
        groups: dict[str, list[str]] = {}
        for tool in data["tools"]:
            groups.setdefault(tool["group_label"], []).append(tool["name"])
        order = [GROUP_LABELS[g] for g in GROUPS]
        for label in sorted(groups, key=lambda g: order.index(g) if g in order else 99):
            names = groups[label]
            lines.append(f"    {label} ({len(names)}): " + ", ".join(names[:12]) + (" …" if len(names) > 12 else ""))
    sandbox = data.get("sandbox")
    if sandbox:
        lines.append("")
        started = "started" if sandbox["started"] else "didn't finish starting"
        contacted = ", ".join(sandbox["contacted"]) or "nothing"
        tools = f"{sandbox['tools']} tool" + ("" if sandbox["tools"] == 1 else "s")
        lines.append(f"  Trial run: it {started} in {sandbox['seconds']}s, offered {tools}, and contacted {contacted}.")
    if data["checked"]:
        lines.append("")
        lines.append("  Checked: " + "; ".join(data["checked"]) + ".")
    for note in data["not_checked"]:
        lines.append("  Not checked: " + note)
    return "\n".join(lines)


def _ago(days: int) -> str:
    if days < 1:
        return "today"
    if days < 60:
        return f"{days} days ago"
    if days < 730:
        return f"{days // 30} months ago"
    return f"{days // 365} years ago"
