"""Recognising SQL and destructive tools of Postgres MCP servers (spec 4.2)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from ai_guardian.guard.config import Config, SqlToolRule
from ai_guardian.guard.tools import (
    DB_HINTS,
    DESTRUCTIVE_TOOLS,
    GENERIC_SQL_TOOLS,
    SPECIFIC_SQL_TOOLS,
    inspect_tool_call,
    split_tool_name,
)

ROOT = Path(__file__).resolve().parents[1]
CFG = Config()


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("mcp__supabase__execute_sql", ("supabase", "execute_sql")),
        ("mcp__claude_ai_Supabase__execute_sql", ("claude_ai_Supabase", "execute_sql")),
        ("mcp__plugin_db_neon__run_sql", ("plugin_db_neon", "run_sql")),
        ("Bash", (None, "Bash")),
        ("mcp__broken", (None, "mcp__broken")),
    ],
)
def test_split_tool_name(name, expected):
    assert split_tool_name(name) == expected


def test_supabase_execute_sql():
    call = inspect_tool_call("mcp__supabase__execute_sql", {"project_id": "abcd", "query": "select 1"}, CFG)
    assert call.kind == "sql"
    assert call.sql == ("select 1",)
    assert call.target.key() == "supabase:abcd"
    assert call.target.label == "supabase project abcd"


def test_claude_ai_connector_matches_supabase():
    call = inspect_tool_call(
        "mcp__claude_ai_Supabase__execute_sql", {"project_id": "abcd", "query": "select 1"}, CFG
    )
    assert (call.kind, call.sql, call.target.key()) == ("sql", ("select 1",), "supabase:abcd")


def test_neon_run_sql_in_a_plugin():
    call = inspect_tool_call("mcp__plugin_db_neon__run_sql", {"sql": "select 1", "project_id": "p1"}, CFG)
    assert call.sql == ("select 1",)
    assert call.target.key() == "neon:p1"


def test_neon_params_wrapper_and_camel_case_project():
    call = inspect_tool_call("mcp__neon__run_sql", {"params": {"sql": "select 1", "projectId": "p2"}}, CFG)
    assert call.sql == ("select 1",)
    assert call.target.key() == "neon:p2"


def test_run_sql_transaction_lists():
    call = inspect_tool_call(
        "mcp__neon__run_sql_transaction", {"sqlStatements": ["select 1", "drop table t"], "project_id": "p"}, CFG
    )
    assert call.sql == ("select 1", "drop table t")


def test_reference_server_query():
    call = inspect_tool_call("mcp__postgres__query", {"sql": "select 1"}, CFG)
    assert call.kind == "sql"
    assert call.target.key() == "mcp:postgres"
    assert call.target.label == "MCP server postgres"


@pytest.mark.parametrize(
    ("name", "tool_input"),
    [
        ("mcp__slack__search", {"query": "select a"}),
        ("mcp__github__search_code", {"query": "drop table"}),
        ("mcp__mongodb__query", {"query": {"find": "users"}}),
        ("mcp__vercel__delete_project", {"project_id": "x"}),
        ("mcp__supabase__list_tables", {"project_id": "x"}),
        ("Bash", {"command": "ls"}),
    ],
)
def test_not_database_tools(name, tool_input):
    assert inspect_tool_call(name, tool_input, CFG) is None


def test_explain_query_without_and_with_analyze():
    plain = inspect_tool_call("mcp__pg__explain_query", {"sql": "DELETE FROM a", "analyze": False}, CFG)
    assert plain.sql == ("EXPLAIN DELETE FROM a",)
    ran = inspect_tool_call("mcp__pg__explain_query", {"sql": "DELETE FROM a", "analyze": True}, CFG)
    assert ran.sql == ("DELETE FROM a",)
    odd = inspect_tool_call("mcp__pg__explain_query", {"sql": "DELETE FROM a", "analyze": "yes"}, CFG)
    assert odd.sql == ("DELETE FROM a",)


def test_destructive_tool():
    call = inspect_tool_call("mcp__supabase__delete_branch", {"branch_id": "b1", "project_id": "abcd"}, CFG)
    assert call.kind == "destructive_tool"
    assert "deletes" in call.effect
    assert call.target.key() == "supabase:abcd"


@pytest.mark.parametrize(
    "tool_input",
    [{"query": ["x"]}, {"query": None}, {"project_id": "a"}, None, ["select 1"], {"query": "select 1", "sql": 5}],
)
def test_unusable_arguments_of_a_sql_tool(tool_input):
    call = inspect_tool_call("mcp__supabase__execute_sql", tool_input, CFG)
    assert call.kind == "unusable"


def test_custom_sql_tool_from_config():
    cfg = Config(sql_tools=(SqlToolRule("mcp__x__run", "statement"),))
    call = inspect_tool_call("mcp__x__run", {"statement": "drop table t"}, cfg)
    assert call.kind == "sql"
    assert call.sql == ("drop table t",)
    assert inspect_tool_call("mcp__x__run", {"statement": "drop table t"}, CFG) is None
    assert inspect_tool_call("mcp__x__run", {"other": 1}, cfg).kind == "unusable"


def test_dbhub_multi_source_names():
    call = inspect_tool_call("mcp__dbhub__execute_sql_prod", {"query": "select 1"}, CFG)
    assert call.kind == "sql"


def test_quick_filter_covers_every_recognised_tool():
    """hooks/guard must pass every tool name this module recognises."""
    guard = (ROOT / "hooks" / "guard").read_text()
    hints = re.search(r'^MCP_HINTS="([^"]+)"', guard, re.M).group(1)
    pattern = re.compile(hints, re.I)
    names = set(SPECIFIC_SQL_TOOLS) | set(GENERIC_SQL_TOOLS) | set(DESTRUCTIVE_TOOLS) | {"explain_query"}
    for base in names:
        for hint in DB_HINTS:
            assert pattern.search(f"mcp__{hint}__{base}"), (hint, base)


def test_custom_sql_tool_may_take_a_list():
    cfg = Config(sql_tools=(SqlToolRule("mcp__x__batch", "stmts"),))
    call = inspect_tool_call("mcp__x__batch", {"stmts": ["select 1", "drop table t"]}, cfg)
    assert call.sql == ("select 1", "drop table t")


@pytest.mark.parametrize("name", ["mcp__internal__execute_sql", "mcp__internal__apply_migration"])
def test_project_id_alone_does_not_make_a_supabase_target(name):
    call = inspect_tool_call(name, {"project_id": "prod", "query": "select 1"}, CFG)
    assert call.target.key() == "mcp:internal"


def test_project_id_alone_does_not_make_a_neon_target():
    call = inspect_tool_call("mcp__internal__run_sql", {"project_id": "prod", "sql": "select 1"}, CFG)
    assert call.target.key() == "mcp:internal"
