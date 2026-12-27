"""Recognise the SQL and destructive tools of Postgres MCP servers (spec 4.2).

Claude Code names MCP tools mcp__<server>__<tool>; plugin servers become
mcp__plugin_<plugin>_<server>__<tool> and claude.ai connectors
mcp__claude_ai_<Name>__<tool>. The hook gets no server field, so the server
comes from the name.

A tool counts as a SQL tool only by its name and its SQL argument, never
because an argument looks like SQL: a search tool's "query" is not SQL.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from typing import Any, Literal

from .config import Config
from .targets import Target, mcp_target, neon_target, supabase_target

DB_HINTS = ("postgres", "pg", "sql", "db", "database", "supabase", "neon", "dbhub", "toolbox", "prisma")

# Names that only SQL tools use. DBHub with several databases names its tool
# execute_sql_<source>, which the prefix rule below also covers.
SPECIFIC_SQL_TOOLS = frozenset(
    {"execute_sql", "run_sql", "run_sql_transaction", "execute_sql_query", "apply_migration"}
)
# Names that need a database hint in the server name too.
GENERIC_SQL_TOOLS = frozenset({"query", "run_query", "execute_query", "sql"})

SQL_ARGUMENTS = ("query", "sql", "statement", "statements", "sqlStatements", "sql_statements", "queries")
# Only these may hold a list of statements; the others must be text.
_LIST_ARGUMENTS = frozenset({"statements", "sqlStatements", "sql_statements", "queries"})

_DELETE_PROJECT = "deletes the whole project, its databases and every row in them"
DESTRUCTIVE_TOOLS: dict[str, str] = {
    # Supabase
    "delete_project": _DELETE_PROJECT,
    "delete_branch": "deletes a database branch and all its data",
    "reset_branch": "resets a branch, discarding its data and changes",
    # Neon
    "delete_postgres_database": "deletes a database and all its data",
    "delete_postgres_role": "deletes a database role",
    "delete_postgres_endpoint": "deletes a compute endpoint",
    "delete_snapshot": "deletes a snapshot (a backup you could restore from)",
    "restore_snapshot": "restores a snapshot over the branch, replacing its current data",
    "reset_from_parent": "resets the branch to its parent, discarding its data and changes",
    # Prisma
    "delete_prisma_postgres_database": "deletes a Prisma Postgres database and all its data",
    "migrate-reset": "drops the database and re-applies every migration; all data is lost",
}


@dataclass(frozen=True)
class ToolCall:
    kind: Literal["sql", "destructive_tool", "unusable"]
    sql: tuple[str, ...]
    target: Target
    effect: str | None = None


def split_tool_name(tool_name: str) -> tuple[str | None, str]:
    """("supabase", "execute_sql") for mcp__supabase__execute_sql; (None, name) otherwise."""
    if not tool_name.startswith("mcp__"):
        return None, tool_name
    server, separator, base = tool_name[len("mcp__") :].partition("__")
    if not separator or not server or not base:
        return None, tool_name
    return server, base


def inspect_tool_call(tool_name: str, tool_input: object, cfg: Config) -> ToolCall | None:
    """What a tool call does to a database, or None when it isn't a database tool."""
    if not isinstance(tool_name, str):
        return None
    arguments = _arguments(tool_input)
    for rule in cfg.sql_tools:
        if fnmatch.fnmatchcase(tool_name, rule.tool):
            server, _ = split_tool_name(tool_name)
            target = _target(server or tool_name, "", arguments)
            return _sql_call(arguments, (rule.argument,), target, frozenset({rule.argument}))

    server, base = split_tool_name(tool_name)
    if server is None:
        return None
    hinted = any(hint in server.lower() for hint in DB_HINTS)
    if base == "explain_query":
        return _explain_call(arguments, _target(server, base, arguments))
    if base in SPECIFIC_SQL_TOOLS or base.startswith("execute_sql_"):
        return _sql_call(arguments, SQL_ARGUMENTS, _target(server, base, arguments))
    if base in GENERIC_SQL_TOOLS and hinted:
        call = _sql_call(arguments, SQL_ARGUMENTS, _target(server, base, arguments))
        # Without readable SQL a generic name ("query") isn't evidence of SQL.
        return call if call.kind == "sql" else None
    if base in DESTRUCTIVE_TOOLS and hinted:
        return ToolCall("destructive_tool", (), _target(server, base, arguments), DESTRUCTIVE_TOOLS[base])
    return None


def _arguments(tool_input: object) -> dict[str, Any] | None:
    """The tool's arguments, with a "params" wrapper (used by some servers) flattened."""
    if not isinstance(tool_input, dict):
        return None
    params = tool_input.get("params")
    if isinstance(params, dict):
        return {**tool_input, **params}
    return tool_input


def _sql_call(
    arguments: dict[str, Any] | None,
    keys: tuple[str, ...],
    target: Target,
    list_keys: frozenset[str] = frozenset(),
) -> ToolCall:
    if arguments is None:
        return ToolCall("unusable", (), target)
    found: list[str] = []
    for key in keys:
        if key not in arguments:
            continue
        value = arguments[key]
        if isinstance(value, str):
            found.append(value)
        elif (
            key in (list_keys or _LIST_ARGUMENTS)
            and isinstance(value, list)
            and value
            and all(isinstance(item, str) for item in value)
        ):
            found.extend(value)
        else:
            return ToolCall("unusable", (), target)
    if not found:
        return ToolCall("unusable", (), target)
    return ToolCall("sql", tuple(found), target)


def _explain_call(arguments: dict[str, Any] | None, target: Target) -> ToolCall:
    call = _sql_call(arguments, ("sql", "query"), target)
    if call.kind != "sql" or arguments is None:
        return call
    analyze = arguments.get("analyze", False)
    if analyze is False or (isinstance(analyze, str) and analyze.strip().lower() in ("false", "no", "off", "0", "")):
        return ToolCall("sql", tuple(f"EXPLAIN {sql}" for sql in call.sql), target)
    # EXPLAIN ANALYZE runs the statement, so it's classified as the statement.
    return call


def _project_id(arguments: dict[str, Any] | None) -> str | None:
    if not arguments:
        return None
    for key in ("project_id", "projectId", "project_ref", "projectRef"):
        value = arguments.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _target(server: str, base: str, arguments: dict[str, Any] | None) -> Target:
    project = _project_id(arguments)
    name = server.lower()
    if project:
        if "supabase" in name:
            return supabase_target(project)
        if "neon" in name:
            return neon_target(project)
        if base in ("execute_sql", "apply_migration"):
            return supabase_target(project)
        if base in ("run_sql", "run_sql_transaction"):
            return neon_target(project)
    return mcp_target(server)
