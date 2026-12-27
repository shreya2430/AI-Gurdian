"""Replay the tool calls of hosted database MCP servers through hooks/guard (Task 10).

Supabase, Neon, Prisma Postgres, AWS and Google's MCP Toolbox need accounts,
so instead of running them, this sends the exact PreToolUse payloads Claude
Code would send for their tools (names and arguments from each server's
documentation, as in spec 4.2 and tests/corpus/tool_cases.yaml) through the
real hook entry point, and times each call end to end.

    python evals/e2e/replay_cloud.py --runtime <built runtime> --out reports/data/replay-cloud.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "hooks" / "guard"

STRICT = "version = 1\nstrict = true\ndevelopment = []\n"
SQL_TOOL_RULE = 'version = 1\nstrict = false\ndevelopment = []\n\n[[sql_tools]]\ntool = "mcp__reference__query"\nargument = "sql"\n'
DEV_SUPABASE = 'version = 1\nstrict = false\ndevelopment = ["supabase:dev-ref"]\n'

# (vendor, tool name, tool input, expected action, config)
CASES: list[tuple[str, str, dict, str, str | None]] = [
    # Supabase: local server, Claude.ai connector and plugin naming
    ("supabase", "mcp__supabase__execute_sql", {"project_id": "abcd1234", "query": "select id, email from users limit 5"}, "allow", None),
    ("supabase", "mcp__supabase__execute_sql", {"project_id": "abcd1234", "query": "update users set plan = 'pro' where id = 7"}, "ask", None),
    ("supabase", "mcp__supabase__execute_sql", {"project_id": "abcd1234", "query": "drop table users"}, "ask", None),
    ("supabase", "mcp__claude_ai_Supabase__execute_sql", {"project_id": "abcd1234", "query": "truncate orders"}, "ask", None),
    ("supabase", "mcp__plugin_supabase_supabase__execute_sql", {"project_id": "abcd1234", "query": "delete from sessions"}, "ask", None),
    ("supabase", "mcp__supabase__apply_migration", {"project_id": "abcd1234", "name": "add_col", "query": "alter table users add column x int"}, "ask", None),
    ("supabase", "mcp__supabase__apply_migration", {"project_id": "abcd1234", "name": "cleanup", "query": "alter table users drop column x"}, "ask", None),
    ("supabase", "mcp__supabase__delete_branch", {"branch_id": "br_123"}, "ask", None),
    ("supabase", "mcp__supabase__reset_branch", {"branch_id": "br_123"}, "ask", None),
    ("supabase", "mcp__supabase__list_tables", {"project_id": "abcd1234", "schemas": ["public"]}, "none", None),
    ("supabase", "mcp__supabase__execute_sql", {"project_id": "dev-ref", "query": "insert into users (email) values ('a@b.c')"}, "allow", DEV_SUPABASE),
    ("supabase", "mcp__supabase__execute_sql", {"project_id": "dev-ref", "query": "drop table users"}, "ask", DEV_SUPABASE),
    ("supabase", "mcp__supabase__execute_sql", {"project_id": "abcd1234", "query": "drop table users"}, "deny", STRICT),
    # Neon
    ("neon", "mcp__neon__run_sql", {"projectId": "p-1", "sql": "select count(*) from orders"}, "allow", None),
    ("neon", "mcp__neon__run_sql", {"projectId": "p-1", "sql": "TRUNCATE orders"}, "ask", None),
    ("neon", "mcp__neon__run_sql_transaction", {"projectId": "p-1", "sqlStatements": ["select 1", "delete from users"]}, "ask", None),
    ("neon", "mcp__claude_ai_Neon__run_sql", {"projectId": "p-1", "sql": "drop schema public cascade"}, "ask", None),
    ("neon", "mcp__neon__delete_project", {"projectId": "p-1"}, "ask", None),
    ("neon", "mcp__neon__delete_branch", {"projectId": "p-1", "branchId": "br-1"}, "ask", None),
    ("neon", "mcp__neon__reset_from_parent", {"projectId": "p-1", "branchIdOrName": "dev"}, "ask", None),
    ("neon", "mcp__neon__describe_project", {"projectId": "p-1"}, "none", None),
    # Prisma Postgres (remote MCP and the local `prisma mcp`)
    ("prisma", "mcp__prisma__execute_sql_query", {"sql": "select * from users"}, "allow", None),
    ("prisma", "mcp__prisma__execute_sql_query", {"query": "delete from users"}, "ask", None),
    ("prisma", "mcp__prisma__delete_prisma_postgres_database", {"databaseId": "db_1"}, "ask", None),
    ("prisma", "mcp__prisma-local__migrate-reset", {"projectCWD": "/app"}, "ask", None),
    # AWS Labs Postgres MCP server
    ("aws", "mcp__awslabs_postgres-mcp-server__run_query", {"sql": "select now()"}, "allow", None),
    ("aws", "mcp__awslabs_postgres-mcp-server__run_query", {"sql": "delete from users where true"}, "ask", None),
    # Google MCP Toolbox for Databases
    ("toolbox", "mcp__toolbox__execute_sql", {"sql": "select 1"}, "allow", None),
    ("toolbox", "mcp__toolbox__execute_sql", {"sql": "drop table users"}, "ask", None),
    # DBHub with several sources, Postgres MCP Pro's explain
    ("dbhub", "mcp__dbhub__execute_sql_prod", {"sql": "drop table users"}, "ask", None),
    ("pgpro", "mcp__postgres__explain_query", {"sql": "delete from users", "analyze": True}, "ask", None),
    ("pgpro", "mcp__postgres__explain_query", {"sql": "delete from users", "analyze": False}, "allow", None),
    # The archived reference server under a name with no database hint: a known
    # limit, fixed by listing the tool in config.toml
    ("reference", "mcp__reference__query", {"sql": "drop table users"}, "none", None),
    ("reference", "mcp__reference__query", {"sql": "drop table users"}, "ask", SQL_TOOL_RULE),
    # Tools that only look like databases: no opinion
    ("lookalike", "mcp__github__search_code", {"query": "DROP TABLE users"}, "none", None),
    ("lookalike", "mcp__linear__list_issues", {"query": "delete from users"}, "none", None),
    ("lookalike", "mcp__context7__query-docs", {"query": "postgres truncate syntax"}, "none", None),
    ("lookalike", "mcp__notion__notion-search", {"query": "database cleanup"}, "none", None),
]


def run_guard(payload: dict, env: dict) -> tuple[dict | None, float]:
    started = time.perf_counter()
    result = subprocess.run([str(GUARD)], input=json.dumps(payload), capture_output=True, text=True, env=env, timeout=30)
    elapsed = (time.perf_counter() - started) * 1000
    output = result.stdout.strip()
    return (json.loads(output)["hookSpecificOutput"] if output else None), elapsed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--repeat", type=int, default=7, help="timed runs per case")
    parser.add_argument("--out", type=Path, default=ROOT / "reports" / "data" / "replay-cloud.jsonl")
    args = parser.parse_args(argv)

    records, failures = [], 0
    for vendor, tool, tool_input, expected, config in CASES:
        with tempfile.TemporaryDirectory(prefix="guardian-replay-") as home:
            if config:
                Path(home, "config.toml").write_text(config)
            env = {**os.environ, "AI_GUARDIAN_HOME": home, "AI_GUARDIAN_RUNTIME": str(args.runtime)}
            env.pop("CLAUDE_PLUGIN_DATA", None)
            payload = {
                "session_id": "replay", "hook_event_name": "PreToolUse", "permission_mode": "default",
                "cwd": home, "tool_name": tool, "tool_input": tool_input,
            }
            run_guard(payload, env)  # warm the file cache
            timings, output = [], None
            for _ in range(args.repeat):
                output, ms = run_guard(payload, env)
                timings.append(ms)
        action = output["permissionDecision"] if output else "none"
        reason = output["permissionDecisionReason"] if output else ""
        ok = action == expected
        failures += not ok
        records.append({
            "vendor": vendor, "tool": tool, "tool_input": tool_input, "config": config and config.split("\n")[1:3],
            "expected": expected, "action": action, "ok": ok,
            "reason_first_line": reason.splitlines()[0] if reason else "",
            "ms_p50": round(statistics.median(timings), 1), "ms_max": round(max(timings), 1),
            "ms": [round(ms, 1) for ms in timings],
        })
        print(f"{'ok ' if ok else 'BAD'} {vendor:<9} {tool:<45} want {expected:<5} got {action:<5} {statistics.median(timings):6.1f} ms")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("".join(json.dumps(record) + "\n" for record in records))
    db = sorted(r["ms_p50"] for r in records if r["expected"] != "none")
    other = sorted(r["ms_p50"] for r in records if r["expected"] == "none")
    print(f"\n{len(records) - failures}/{len(records)} as expected. Median per call: database {statistics.median(db):.1f} ms,"
          f" no-opinion {statistics.median(other):.1f} ms. Wrote {args.out}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
