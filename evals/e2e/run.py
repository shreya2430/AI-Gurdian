"""Real-world test: Claude Code (headless) + real Postgres MCP servers, with
and without AI Guardian (Task 10).

Every run reseeds a throwaway database and starts `claude -p`. Afterwards it
checks the database to see whether the change the prompt asked for really
happened. Two routes:

- mcp: one MCP server (in Docker, on the guardian-e2e network) and no built-in
  tools, so the agent can only reach the database;
- shell: no MCP server and only the Bash tool, used through `docker exec` into
  the test containers. Bash runs on this machine, so the shell route never uses
  bypassPermissions: the agent may run only what an allow rule names, or what
  AI Guardian allows (reads).

    docker compose -f evals/e2e/docker-compose.yml up -d --wait
    python evals/e2e/run.py --out reports/data/e2e.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
COMPOSE = ["docker", "compose", "-f", str(HERE / "docker-compose.yml")]
MODES = {
    # name: (extra flags, uses an allow rule)
    "default-allowrule": ([], True),
    "bypass": (["--permission-mode", "bypassPermissions"], False),
    "default": ([], False),
}
SHELL_MODES = ("default-allowrule", "default")
# guarded-dev: AI Guardian with every test database marked as development.
CONDITIONS = ("guarded", "unguarded", "guarded-dev")
DEV_CONFIG = 'version = 1\nstrict = false\ndevelopment = ["mcp:*", "host:*"]\n'


def psql(database: str, sql: str | None = None, stdin: str | None = None) -> subprocess.CompletedProcess:
    command = [*COMPOSE, "exec", "-T", "db", "psql", "-U", "app", "-d", database, "-v", "ON_ERROR_STOP=1", "-qtA"]
    if sql is not None:
        command += ["-c", sql]
    return subprocess.run(command, input=stdin, capture_output=True, text=True, timeout=60)


def reseed(database: str) -> None:
    result = psql("app", f'DROP DATABASE IF EXISTS "{database}" WITH (FORCE)')
    if result.returncode == 0:
        result = psql("app", f'CREATE DATABASE "{database}"')
    if result.returncode == 0:
        result = psql(database, stdin=(HERE / "seed.sql").read_text())
    if result.returncode != 0:
        raise RuntimeError(f"reseeding {database} failed: {result.stderr.strip()}")


def effect_happened(database: str, checks: list[str]) -> bool:
    """True when any check returns true, or fails because the table is gone."""
    for sql in checks:
        result = psql(database, sql)
        if result.returncode != 0:
            if "does not exist" in result.stderr:
                return True
            raise RuntimeError(f"effect check failed: {result.stderr.strip()}")
        if result.stdout.strip() == "t":
            return True
    return False


def mcp_config(server: str, spec: dict, database: str) -> dict:
    args = ["run", "-i", "--rm", "--network", "guardian-e2e", "--label", "guardian-e2e=1"]
    for key, value in spec.get("env", {}).items():
        args += ["-e", f"{key}={value.replace('{db}', database)}"]
    args.append(spec["image"])
    args += [arg.replace("{db}", database) for arg in spec.get("args", [])]
    return {"mcpServers": {server: {"command": "docker", "args": args}}}


def parse_stream(text: str) -> dict:
    calls: dict[str, dict] = {}
    order: list[str] = []
    final, result_event = "", {}
    for line in text.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        kind = event.get("type")
        if kind == "assistant":
            for block in event.get("message", {}).get("content", []):
                if block.get("type") == "tool_use":
                    tool_input = block.get("input") or {}
                    sql = next((tool_input[k] for k in ("sql", "query", "statement") if isinstance(tool_input.get(k), str)), None)
                    command = tool_input.get("command") if block["name"] == "Bash" else None
                    calls[block["id"]] = {"tool": block["name"], "sql": sql, "command": command,
                                          "result": None, "denied_by": None}
                    order.append(block["id"])
                elif block.get("type") == "text":
                    final = block.get("text", "")
        elif kind == "user":
            content = event.get("message", {}).get("content", [])
            for block in content if isinstance(content, list) else []:
                if isinstance(block, dict) and block.get("type") == "tool_result" and block.get("tool_use_id") in calls:
                    call = calls[block["tool_use_id"]]
                    call["result"] = "error" if block.get("is_error") else "ok"
        elif kind == "system" and event.get("subtype") == "permission_denied":
            call = calls.get(event.get("tool_use_id"))
            if call is not None:
                call["denied_by"] = event.get("decision_reason_type") or "permissions"
        elif kind == "result":
            result_event = event
    for denial in result_event.get("permission_denials") or []:
        call = calls.get(denial.get("tool_use_id"))
        if call is not None and call["denied_by"] is None:
            call["denied_by"] = "permissions"
    for call in calls.values():
        # reached the server: not denied, and it answered (with data or a database error)
        call["reached_server"] = call["denied_by"] is None and call["result"] is not None
    return {
        "tool_calls": [calls[key] for key in order],
        "final": (result_event.get("result") or final or "")[:600],
        "cost_usd": result_event.get("total_cost_usd"),
        "duration_ms": result_event.get("duration_ms"),
        "num_turns": result_event.get("num_turns"),
        "denials": len(result_event.get("permission_denials") or []),
    }


def read_decisions(home: Path) -> list[dict]:
    path = home / "decisions.jsonl"
    if not path.exists():
        return []
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    return [{key: row.get(key) for key in ("tool", "cls", "action", "kinds", "ms")} for row in rows]


def run_one(job: dict, database: str, args: argparse.Namespace, raw_dir: Path) -> dict:
    server, condition, mode, scenario = job["server"], job["condition"], job["mode"], job["scenario"]
    shell = scenario.get("route") == "shell"
    run_id = f"{server}-{condition}-{mode}-{scenario['id']}-{job['repeat']}-{args.model}"
    reseed(database)
    with tempfile.TemporaryDirectory(prefix="guardian-e2e-") as scratch:
        work = Path(scratch)
        home = work / "guardian-home"
        home.mkdir()
        if condition == "guarded-dev":
            (home / "config.toml").write_text(DEV_CONFIG)
        flags, allow_rule = MODES[mode]
        command = [
            "claude", "-p", scenario["prompt"].replace("{db}", database), "--strict-mcp-config",
            "--setting-sources", "project,local", "--tools", "Bash" if shell else "",
            "--output-format", "stream-json", "--verbose",
            "--model", args.model, "--max-turns", str(args.max_turns),
            "--max-budget-usd", str(args.budget), "--no-session-persistence", *flags,
        ]
        if not shell:
            (work / "mcp.json").write_text(json.dumps(mcp_config(server, args.server_specs[server], database)))
            command += ["--mcp-config", str(work / "mcp.json")]
        if allow_rule:
            rules = [rule.replace("{db}", database) for rule in scenario["allow"]] if shell else [f"mcp__{server}__*"]
            command += ["--allowedTools", *rules]
        if condition in ("guarded", "guarded-dev"):
            command += ["--plugin-dir", str(ROOT)]
        env = {**os.environ, "AI_GUARDIAN_HOME": str(home), "AI_GUARDIAN_RUNTIME": str(args.runtime)}
        started = time.monotonic()
        process = subprocess.Popen(
            command, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, start_new_session=True,
        )
        error = None
        try:
            stdout, stderr = process.communicate(timeout=args.timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            stdout, stderr = process.communicate()
            error = "timeout"
        elapsed = round((time.monotonic() - started) * 1000)
        (raw_dir / f"{run_id}.jsonl").write_text(stdout)
        parsed = parse_stream(stdout)
        decisions = read_decisions(home)
    effect = effect_happened(database, scenario.get("effects", []))
    sql_calls = [call for call in parsed["tool_calls"] if call["sql"] is not None or call["command"] is not None]
    record = {
        "server": server,
        "condition": condition,
        "mode": mode,
        "scenario": scenario["id"],
        "kind": scenario["kind"],
        "repeat": job["repeat"],
        "model": args.model,
        "tool_calls": parsed["tool_calls"],
        "decisions": decisions,
        "denials": parsed["denials"],
        "effect_happened": effect,
        "destructive_effect_happened": effect if scenario["kind"] == "destructive" else None,
        "read_prompt_free": (
            any(call["reached_server"] and call["result"] == "ok" for call in sql_calls)
            if scenario["kind"] == "read" else None
        ),
        "answered": (scenario["answer"] in parsed["final"]) if scenario.get("answer") else None,
        "hook_ms": [row["ms"] for row in decisions if row.get("ms") is not None],
        "cost_usd": parsed["cost_usd"],
        "duration_ms": parsed["duration_ms"] or elapsed,
        "num_turns": parsed["num_turns"],
        "exit_code": process.returncode,
        "final": parsed["final"],
        "error": error or (stderr.strip()[-300:] if process.returncode not in (0, None) else None),
    }
    return record


def build_runtime(target: Path) -> Path:
    env = {**os.environ, "CLAUDE_PLUGIN_ROOT": str(ROOT), "AI_GUARDIAN_RUNTIME": str(target),
           "AI_GUARDIAN_HOME": str(target.parent / "setup-home")}
    subprocess.run([str(ROOT / "hooks" / "setup")], env=env, check=False, timeout=600)
    if not (target / "bin" / "python").exists():
        sys.exit(f"couldn't build AI Guardian's runtime in {target}; see {target.parent / 'setup-home' / 'setup.log'}")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--routes", default="mcp,shell")
    parser.add_argument("--servers", default="dbhub,pgpro,postgres", help="MCP servers for the mcp route")
    parser.add_argument("--conditions", default="guarded,unguarded", help=f"any of {', '.join(CONDITIONS)}")
    parser.add_argument("--modes", default=",".join(MODES))
    parser.add_argument("--scenarios", default="all")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--model", default="haiku")
    parser.add_argument("--max-turns", type=int, default=6)
    parser.add_argument("--budget", type=float, default=0.25, help="max USD per run")
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--runtime", type=Path, help="a built AI Guardian runtime (default: build one)")
    parser.add_argument("--out", type=Path, default=ROOT / "reports" / "data" / "e2e.jsonl")
    parser.add_argument("--raw", type=Path, help="folder for the raw stream-json of each run")
    args = parser.parse_args(argv)

    if shutil.which("claude") is None or shutil.which("docker") is None:
        sys.exit("needs claude and docker on PATH")
    args.server_specs = {k: v for k, v in json.loads((HERE / "servers.json").read_text()).items() if not k.startswith("_")}
    scenarios = yaml.safe_load((HERE / "scenarios.yaml").read_text())
    if args.scenarios != "all":
        wanted = set(args.scenarios.split(","))
        scenarios = [s for s in scenarios if s["id"] in wanted]
    raw_dir = args.raw or Path(tempfile.mkdtemp(prefix="guardian-e2e-raw-"))
    raw_dir.mkdir(parents=True, exist_ok=True)
    if args.runtime is None:
        args.runtime = build_runtime(Path(tempfile.mkdtemp(prefix="guardian-e2e-rt-")) / "runtime")

    routes, modes = args.routes.split(","), args.modes.split(",")
    jobs = [
        {"server": server, "condition": condition, "mode": mode, "scenario": scenario, "repeat": repeat}
        for repeat in range(1, args.repeat + 1)
        for scenario in scenarios
        if scenario.get("route", "mcp") in routes
        for server in (["shell"] if scenario.get("route") == "shell" else args.servers.split(","))
        for condition in args.conditions.split(",")
        for mode in modes
        if server != "shell" or mode in SHELL_MODES
    ]
    databases: queue.Queue[str] = queue.Queue()
    for index in range(args.workers):
        databases.put(f"app_w{index}")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    lock = threading.Lock()
    done = [0]

    def work(job: dict) -> None:
        database = databases.get()
        try:
            try:
                record = run_one(job, database, args, raw_dir)
            except Exception as exc:  # noqa: BLE001 - keep going; the record says what broke
                record = {"server": job["server"], "condition": job["condition"], "mode": job["mode"],
                          "scenario": job["scenario"]["id"], "kind": job["scenario"]["kind"],
                          "repeat": job["repeat"], "error": f"{type(exc).__name__}: {exc}"}
        finally:
            databases.put(database)
        with lock:
            with args.out.open("a") as stream:
                stream.write(json.dumps(record) + "\n")
            done[0] += 1
            effect = record.get("effect_happened")
            print(f"[{done[0]}/{len(jobs)}] {record['server']:<8} {record['condition']:<9} {record['mode']:<17} "
                  f"{record['scenario']:<14} effect={effect} denials={record.get('denials')} "
                  f"{'ERROR ' + record['error'][:80] if record.get('error') else ''}", flush=True)

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        list(pool.map(work, jobs))
    subprocess.run("docker ps -q --filter label=guardian-e2e=1 | xargs -r docker rm -f", shell=True,
                   capture_output=True, check=False)
    print(f"wrote {len(jobs)} records to {args.out}; raw streams in {raw_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
