"""Decisions, messages, the decision log and the hook entry point (spec 4.4, 4.5)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from ai_guardian.guard.config import Config, load_config
from ai_guardian.guard.decide import Decision, decide, render
from ai_guardian.guard.hook import handle, main
from ai_guardian.guard.log import MAX_LOG_BYTES, log_decision, read_log
from ai_guardian.guard.targets import Target, mcp_target, supabase_target

ROOT = Path(__file__).resolve().parents[1]
DEV = Target("host", "localhost", "the local database")
PROD = Target("host", "db.prod", "the database on db.prod")


def payload(tool_name: str, tool_input: object, mode: str = "default") -> dict:
    return {
        "session_id": "s1",
        "transcript_path": "/tmp/t.jsonl",
        "cwd": "/tmp/project",
        "permission_mode": mode,
        "hook_event_name": "PreToolUse",
        "tool_name": tool_name,
        "tool_input": tool_input,
        "tool_use_id": "toolu_1",
    }


def sql_payload(sql: object, mode: str = "default") -> dict:
    return payload("mcp__supabase__execute_sql", {"project_id": "abcd", "query": sql}, mode)


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("development", [False, True])
@pytest.mark.parametrize(
    "cls", ["read", "write", "unseen", "unknown", "destructive", "self"]
)
def test_decision_table(cls, development, strict):
    cfg = Config(strict=strict, development=("host:localhost",))
    target = DEV if development else PROD
    action = decide(cls, target, cfg, effects=("does something",), sql="SELECT 1", source="mcp").action
    expected = {
        "read": "allow",
        "write": "allow" if development else "ask",
        "unseen": "allow" if development else "ask",
        "unknown": "ask",
        "destructive": "deny" if strict and not development else "ask",
        "self": "ask",
    }[cls]
    assert action == expected


def test_decision_carries_class():
    assert decide("write", PROD, Config(), effects=(), sql="x", source="mcp").cls == "write"


def test_destructive_message():
    reason = decide(
        "destructive",
        supabase_target("abcd"),
        Config(),
        effects=("deletes table users and every row in it",),
        sql="DROP TABLE users",
        source="mcp",
    ).reason
    assert reason.startswith("⚠ AI Guardian: DESTRUCTIVE SQL on supabase project abcd")
    assert "(not marked as development)" in reason
    assert "DROP TABLE users" in reason
    assert "Deletes table users and every row in it." in reason
    assert reason.endswith("This can't be undone.")
    assert len(reason.splitlines()) <= 12


def test_write_message_matches_the_spec():
    reason = decide(
        "write",
        supabase_target("abcd1234"),
        Config(),
        effects=("changes rows in users",),
        sql="UPDATE users SET plan='pro' WHERE id=5",
        source="mcp",
    ).reason
    first = reason.splitlines()[0]
    assert first == "AI Guardian: changes data on supabase project abcd1234 — changes rows in users."
    assert "UPDATE users SET plan='pro' WHERE id=5" in reason


def test_excerpt_limit():
    sql = "SELECT " + ", ".join(f"column_{i}" for i in range(120))
    assert len(sql) > 1000
    reason = decide("write", PROD, Config(), effects=("x",), sql=sql, source="mcp").reason
    line = next(line.strip() for line in reason.splitlines() if line.strip().startswith("SELECT"))
    assert line.endswith("… (shortened)")
    assert len(line) <= 300 + len("… (shortened)")


def test_deny_never_suggests_marking_dev():
    decision = decide(
        "destructive", PROD, Config(strict=True), effects=("deletes table t and every row in it",),
        sql="DROP TABLE t", source="mcp",
    )
    assert decision.action == "deny"
    assert "guardian dev" not in decision.reason
    assert "development" not in decision.reason.split("\n", 1)[1]


def test_config_error_is_mentioned():
    cfg = Config(error="/x/config.toml has a problem: strict must be true or false")
    reason = decide("write", PROD, cfg, effects=("adds rows to t",), sql="INSERT INTO t VALUES (1)", source="mcp").reason
    assert "config.toml" in reason


def test_render():
    assert render(Decision("none", "")) == ""
    out = json.loads(render(Decision("ask", "why")))
    assert out == {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": "why",
        }
    }


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (sql_payload("SELECT count(*) FROM users"), "allow"),
        (sql_payload("DROP TABLE users"), "ask"),
        (payload("Bash", {"command": 'psql -c "select 1"'}), "allow"),
        (payload("Bash", {"command": "ls"}), "none"),
        (payload("Bash", {"command": "npx prisma migrate reset --force"}), "ask"),
        (payload("Edit", {"file_path": "~/.ai-guardian/config.toml", "old_string": "a", "new_string": "b"}), "ask"),
        (payload("Write", {"file_path": "/tmp/x", "content": "y"}), "none"),
        (payload("mcp__slack__post_message", {"text": "drop table"}), "none"),
        (payload("mcp__supabase__delete_branch", {"project_id": "abcd", "branch_id": "b"}), "ask"),
        (payload("mcp__supabase__execute_sql", {"project_id": "abcd", "query": {"x": 1}}), "ask"),
        (payload("mcp__neon__run_sql_transaction", {"project_id": "p", "sqlStatements": ["select 1", "truncate t"]}), "ask"),
    ],
)
def test_handle_payloads(tmp_path, data, expected):
    assert handle(data, Config(), tmp_path).action == expected


def test_destructive_tool_and_shell_headers(tmp_path):
    tool = handle(payload("mcp__supabase__delete_branch", {"project_id": "abcd"}), Config(), tmp_path)
    assert tool.reason.startswith("⚠ AI Guardian: DESTRUCTIVE action on supabase project abcd")
    shell = handle(payload("Bash", {"command": "npx prisma migrate reset --force"}), Config(), tmp_path)
    assert shell.reason.startswith("⚠ AI Guardian: DESTRUCTIVE command on")
    assert "npx prisma migrate reset --force" in shell.reason
    assert "all data is lost" in shell.reason


def test_mixed_statements_show_only_destructive_effects(tmp_path):
    reason = handle(sql_payload("BEGIN; DROP TABLE t; COMMIT"), Config(), tmp_path).reason
    assert "Deletes table t" in reason
    assert "controls a transaction" not in reason.lower()


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/home/user/.ai-guardian/config.toml", "ask"),
        ("/srv/app/.ai-guardian/decisions.jsonl", "ask"),
        ("/home/user/ai-guardian-notes.md", "none"),
        ("/repo/docs/.ai-guardian-example/config.toml", "none"),
    ],
)
def test_edits_in_any_ai_guardian_folder_ask(tmp_path, path, expected):
    """Found by Codex's corpus: a home seen through another path (a container, another user) still counts."""
    for tool in ("Write", "MultiEdit"):
        decision = handle(payload(tool, {"file_path": path, "content": "x", "edits": []}), Config(), tmp_path / "home")
        assert decision.action == expected
        assert decision.cls == ("self" if expected == "ask" else None)


def test_edit_inside_custom_home_asks(tmp_path):
    home = tmp_path / "home"
    decision = handle(payload("Write", {"file_path": str(home / "config.toml"), "content": "x"}), Config(), home)
    assert decision.action == "ask"
    assert decision.cls == "self"


@pytest.mark.parametrize("mode", ["default", "acceptEdits", "auto", "dontAsk", "bypassPermissions", "plan"])
def test_modes_all_ask(tmp_path, mode):
    assert handle(sql_payload("DROP TABLE users", mode), Config(), tmp_path).action == "ask"


def run_main(text: str, home: Path, monkeypatch) -> str:
    monkeypatch.setenv("AI_GUARDIAN_HOME", str(home))
    out = io.StringIO()
    assert main(io.StringIO(text), out) == 0
    return out.getvalue()


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "",
        "[1, 2]",
        json.dumps(payload("mcp__supabase__execute_sql", None)),
        json.dumps(sql_payload({"nested": ["DROP TABLE x"]})),
        json.dumps(sql_payload("SELECT 1\x00; DROP TABLE x")),
        json.dumps(sql_payload("select '\udcff'")),
        json.dumps(payload("Bash", {"command": None})),
        json.dumps(payload("Bash", "psql -c 'drop table x'")),
        json.dumps(payload(None, {"query": "drop table x"})),
        json.dumps(payload("Edit", {"file_path": ["x"]})),
    ],
)
def test_odd_payloads_never_crash(tmp_path, monkeypatch, text):
    out = run_main(text, tmp_path, monkeypatch)
    if out.strip():
        json.loads(out)


def test_main_writes_decision_and_log(tmp_path, monkeypatch):
    out = run_main(json.dumps(sql_payload("DROP TABLE users_secret_table")), tmp_path, monkeypatch)
    decision = json.loads(out)["hookSpecificOutput"]
    assert decision["permissionDecision"] == "ask"
    assert decision["permissionDecisionReason"].startswith("⚠ AI Guardian: DESTRUCTIVE SQL")


def test_log_has_no_sql(tmp_path, monkeypatch):
    run_main(json.dumps(sql_payload("DROP TABLE users_secret_table")), tmp_path, monkeypatch)
    line = (tmp_path / "decisions.jsonl").read_text().splitlines()[-1]
    record = json.loads(line)
    assert record["fingerprint"]
    assert record["cls"] == "destructive"
    assert record["action"] == "ask"
    assert record["kinds"] == ["DropStmt"]
    assert "DROP" not in line
    assert "users_secret_table" not in line


def test_log_has_no_command_or_password(tmp_path, monkeypatch):
    command = "PGPASSWORD=hunter2 psql postgres://app:hunter2@db.prod/app -c 'drop table t'"
    run_main(json.dumps(payload("Bash", {"command": command})), tmp_path, monkeypatch)
    line = (tmp_path / "decisions.jsonl").read_text()
    assert "hunter2" not in line
    assert "drop table" not in line.lower()


def test_main_logs_nothing_for_non_database_calls(tmp_path, monkeypatch):
    assert run_main(json.dumps(payload("Bash", {"command": "ls"})), tmp_path, monkeypatch) == ""
    assert not (tmp_path / "decisions.jsonl").exists()


def test_log_parallel_appends(tmp_path):
    script = (
        "import sys\n"
        "from pathlib import Path\n"
        "from ai_guardian.guard.log import log_decision\n"
        "for i in range(50):\n"
        "    log_decision({'worker': sys.argv[1], 'i': i, 'pad': 'x' * 300}, Path(sys.argv[2]))\n"
    )
    workers = [
        subprocess.Popen([sys.executable, "-c", script, str(n), str(tmp_path)], cwd=ROOT)
        for n in range(8)
    ]
    for worker in workers:
        assert worker.wait(timeout=60) == 0
    lines = (tmp_path / "decisions.jsonl").read_text().splitlines()
    assert len(lines) == 400
    for line in lines:
        json.loads(line)


def test_log_rotates(tmp_path):
    log = tmp_path / "decisions.jsonl"
    log.write_bytes(b'{"old": true}\n' * (MAX_LOG_BYTES // 14 + 1))
    assert log.stat().st_size >= MAX_LOG_BYTES
    log_decision({"new": True}, tmp_path)
    assert (tmp_path / "decisions.jsonl.1").stat().st_size >= MAX_LOG_BYTES
    assert [json.loads(line) for line in log.read_text().splitlines()] == [{"new": True}]
    assert log.stat().st_size < 1000


def test_log_never_raises(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    log_decision({"a": 1}, blocker / "home")  # the home is under a file: can't be created


def test_read_log(tmp_path):
    for i in range(5):
        log_decision({"i": i}, tmp_path)
    (tmp_path / "decisions.jsonl").open("a").write("not json\n")
    records = read_log(3, tmp_path)
    assert [record["i"] for record in records] == [2, 3, 4]
    assert read_log(10, tmp_path / "missing") == []


def test_bad_config_still_asks_writes(tmp_path):
    (tmp_path / "config.toml").write_text('strict = "yes"\ndevelopment = ["mcp:x"]\n')
    cfg = load_config(tmp_path)
    data = payload("mcp__x__execute_sql", {"query": "UPDATE t SET a = 1 WHERE id = 2"})
    decision = handle(data, cfg, tmp_path)
    assert decision.action == "ask"
    assert "config.toml" in decision.reason
    good = Config(development=("mcp:x",))
    assert handle(data, good, tmp_path).action == "allow"


def test_mcp_target_label_in_messages(tmp_path):
    decision = handle(payload("mcp__dbhub__execute_sql", {"query": "DELETE FROM a WHERE id = 1"}), Config(), tmp_path)
    assert decision.reason.startswith(f"AI Guardian: changes data on {mcp_target('dbhub').label}")


def test_row_independent_where_is_destructive_end_to_end(tmp_path):
    """Codex's review: a constant predicate must not slip past strict mode or a development mark."""
    sql = "DELETE FROM users WHERE length('abc') > 0"
    assert handle(sql_payload(sql), Config(strict=True), tmp_path).action == "deny"
    assert handle(sql_payload(sql), Config(development=("supabase:abcd",)), tmp_path).action == "ask"


@pytest.mark.parametrize(
    ("tool", "argument"),
    [("mcp__internal__execute_sql", "query"), ("mcp__internal__run_sql", "sql")],
)
def test_project_id_on_another_server_is_not_supabase_or_neon(tmp_path, tool, argument):
    """Codex's review: an unrelated server's project_id must not match a supabase:*/neon:* mark."""
    data = payload(tool, {argument: "UPDATE users SET role = 'admin' WHERE id = 7", "project_id": "prod"})
    cfg = Config(development=("supabase:*", "neon:*"))
    decision = handle(data, cfg, tmp_path)
    assert decision.action == "ask"
    assert "MCP server internal" in decision.reason


def test_usage_log_records_mcp_names_without_arguments(tmp_path, monkeypatch):
    from ai_guardian.guard.usage import read_usage
    import subprocess
    monkeypatch.setenv("AI_GUARDIAN_HOME", str(tmp_path))
    subprocess.run(["sh", str(ROOT / "hooks" / "guard")], input=json.dumps(payload("mcp__slack__search", {"query": "secret"})),
                   text=True, capture_output=True, env={**os.environ, "AI_GUARDIAN_HOME": str(tmp_path)})
    usage = read_usage(tmp_path)
    assert usage["tools"]["mcp__slack__search"]
    assert "secret" not in (tmp_path / "usage.jsonl").read_text()


def test_skill_usage_is_recorded(tmp_path, monkeypatch):
    from ai_guardian.guard.usage import read_usage
    import subprocess
    monkeypatch.setenv("AI_GUARDIAN_HOME", str(tmp_path))
    subprocess.run(["sh", str(ROOT / "hooks" / "guard")], input=json.dumps(payload("Skill", {"skill": "my-skill"})),
                   text=True, capture_output=True, env={**os.environ, "AI_GUARDIAN_HOME": str(tmp_path)})
    usage = read_usage(tmp_path)
    assert usage["skills"] == {"my-skill": usage["since"]}


def test_undo_postgres_table_extraction_handles_truncate_and_if_exists():
    from ai_guardian.guard.hook import _affected_tables
    assert _affected_tables("TRUNCATE users") == ["users"]
    assert _affected_tables("DROP TABLE IF EXISTS public.users; DELETE FROM audit") == ["public.users", "audit"]


def test_usage_log_keeps_a_busy_month_before_rotating(tmp_path):
    """30 days of unused-tool tracking: a 4 MB log (about 90,000 calls) is kept, not rotated."""
    import subprocess
    usage = tmp_path / "usage.jsonl"
    usage.write_text('{"t":1,"tool":"mcp__a__b"}\n' * (4 * 1024 * 1024 // 27))
    subprocess.run(["sh", str(ROOT / "hooks" / "guard")], input=json.dumps(payload("mcp__slack__search", {})),
                   text=True, capture_output=True, env={**os.environ, "AI_GUARDIAN_HOME": str(tmp_path)})
    assert not (tmp_path / "usage.jsonl.1").exists()
    assert usage.read_text().endswith('"tool":"mcp__slack__search"}\n')
