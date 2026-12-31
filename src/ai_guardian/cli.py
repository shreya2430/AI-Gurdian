import argparse
import asyncio
import json
from pathlib import Path
import sys

from . import __version__
from .cisco import scan_snapshot
from .configure import configure, uninstall
from .discovery import discover
from .guard import commands as guard_commands
from .vet import commands as vet_commands
from .install import commands as install_commands
from .inventory import inventory
from .policy import load_policy, make_policy
from .proxy import run_proxy
from .review import load_json, read_text, render, render_policy, scan


def write_json(path, data):
    from .configure import atomic_write
    atomic_write(path, (json.dumps(data, indent=2) + "\n").encode())


# guardian's own options for vet and add. Everything else from the first word
# that isn't one of them is the thing to check, flags included (npx -y …).
_FLAGS = {"--no-sandbox", "--offline", "--json", "--yes", "--force"}
_VALUED = {"--name", "--scope", "--only", "--preset"}


def _thing_last(argv: list[str]) -> list[str]:
    """Put `--` before the command to check, so `vet npx -y pkg` keeps its -y.

    Guardian's own flags may come before the command or after it.
    """
    if not argv or argv[0] not in ("vet", "add") or "--" in argv:
        return list(argv)
    ours, rest, i = [argv[0]], argv[1:], 0
    while i < len(rest):
        word = rest[i]
        if word in _FLAGS or word in ("-h", "--help") or word.split("=", 1)[0] in _VALUED and "=" in word:
            ours.append(word)
        elif word in _VALUED and i + 1 < len(rest):
            ours += [word, rest[i + 1]]
            i += 1
        else:
            break
        i += 1
    thing, tail = rest[i:], []
    while thing:
        if thing[-1] in _FLAGS or thing[-1].split("=", 1)[0] in _VALUED and "=" in thing[-1]:
            tail.insert(0, thing.pop())
        elif len(thing) > 2 and thing[-2] in _VALUED:
            tail[:0] = thing[-2:]
            del thing[-2:]
        else:
            break
    ours += tail
    return ours + (["--"] + thing if thing else [])


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="guardian",
        description="AI Guardian: stops coding agents from wrecking your Postgres database,"
        " and reviews local AI integrations.",
    )
    parser.add_argument("--version", action="version", version=f"guardian {__version__}")
    sub = parser.add_subparsers(dest="action", required=True)
    guard_commands.add_parsers(sub)
    vet_commands.add_parsers(sub)
    install_commands.add_parsers(sub)
    p = sub.add_parser("scan", help="Review a local configuration, skill or plugin directory")
    p.add_argument("target", type=Path)
    p.add_argument("--report", type=Path, default=Path("guardian-report.html"))
    p.add_argument("--json", type=Path, dest="json_output")
    p.add_argument("--cisco", action="store_true", help="Also scan a tools/list JSON snapshot with Cisco")
    p.add_argument("--strict", action="store_true", help="Exit 3 for high-severity findings")
    p = sub.add_parser("inventory", help="Review common local AI integration locations")
    p.add_argument("--workspace", type=Path, default=Path.cwd())
    p.add_argument("--include-user", action="store_true", help="Also inspect common user-level locations")
    p.add_argument("--report", type=Path, default=Path("guardian-report.html"))
    p.add_argument("--json", type=Path, dest="json_output")
    p.add_argument("--strict", action="store_true")
    p = sub.add_parser("discover", help="Explicitly launch a trusted local MCP server for tool discovery")
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("command", nargs=argparse.REMAINDER)
    p = sub.add_parser("policy", help="Generate a reviewable, default-deny policy from a tool snapshot")
    p.add_argument("snapshot", type=Path)
    p.add_argument("--profile", choices=["filesystem", "postgres"], required=True)
    p.add_argument("--root")
    p.add_argument("--output", type=Path, required=True)
    p = sub.add_parser("run", help="Run the stdio policy proxy")
    p.add_argument("--policy", type=Path, required=True)
    p.add_argument("--audit", type=Path, required=True)
    p.add_argument("command", nargs=argparse.REMAINDER)
    p = sub.add_parser("report", help="Generate a local policy and audit report")
    p.add_argument("--policy", type=Path, required=True)
    p.add_argument("--audit", type=Path)
    p.add_argument("--config", type=Path)
    p.add_argument("--output", type=Path, required=True)
    p = sub.add_parser("install", help="Preview or apply wrapping one local MCP server")
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--server", required=True)
    p.add_argument("--policy", type=Path, required=True)
    p.add_argument("--apply", action="store_true")
    p = sub.add_parser("uninstall", help="Preview or restore a Guardian-managed config")
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--apply", action="store_true")
    args = parser.parse_args(_thing_last(sys.argv[1:] if argv is None else list(argv)))
    if args.action in guard_commands.ACTIONS:
        return guard_commands.run(args)
    if args.action in vet_commands.ACTIONS:
        return vet_commands.run(args)
    if args.action in install_commands.ACTIONS:
        return install_commands.run(args)
    command = getattr(args, "command", [])
    if command and command[0] == "--":
        command = command[1:]
    try:
        if args.action in {"scan", "inventory"}:
            report = scan(args.target) if args.action == "scan" else inventory(args.workspace, args.include_user)
            if args.action == "scan" and args.cisco:
                if not args.target.is_file():
                    raise ValueError("--cisco requires a tools/list JSON file")
                result = scan_snapshot(args.target)
                report["findings"].extend(result["findings"])
                report["checks"].append({"artifact": "Cisco YARA", "status": result["status"]})
                if result["status"] != "completed":
                    report["assessment"] = "incomplete"
                elif result["findings"] and report["assessment"] != "incomplete":
                    report["assessment"] = "needs_review"
            from .configure import atomic_write
            atomic_write(args.report, render(report).encode())
            if args.json_output:
                write_json(args.json_output, report)
            print(f"{report['assessment']}: {len(report['findings'])} findings; report: {args.report}")
            if report["assessment"] == "incomplete":
                return 2
            return 3 if args.strict and any(f["severity"] == "high" for f in report["findings"]) else 0
        if args.action == "discover":
            write_json(args.output, asyncio.run(discover(command)))
            print(f"Tool snapshot saved to {args.output}")
        elif args.action == "policy":
            policy = make_policy(load_json(read_text(args.snapshot)), args.profile, args.root)
            write_json(args.output, policy)
            print(f"Review policy before use: {args.output}")
        elif args.action == "run":
            return run_proxy(load_policy(args.policy), command, args.audit)
        elif args.action == "report":
            from .configure import atomic_write
            atomic_write(args.output, render_policy(load_policy(args.policy), args.audit, args.config).encode())
            print(f"Policy report saved to {args.output}")
        elif args.action == "install":
            print(configure(args.config, args.server, args.policy, args.apply))
        elif args.action == "uninstall":
            print(uninstall(args.config, args.apply))
        return 0
    except (ValueError, OSError, KeyError, TypeError, asyncio.TimeoutError) as exc:
        print(f"Guardian operation failed ({type(exc).__name__}). Check input and configuration.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
