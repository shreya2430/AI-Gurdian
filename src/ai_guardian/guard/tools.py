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
# Servers that are certainly Postgres: a generic "query" tool there that gets
# an SQL argument it can't read asks instead of being let through.
POSTGRES_HINTS = ("postgres", "pg", "supabase", "neon")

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
    # Supabase: its definition says "Merges migrations and edge functions from
    # a development branch to production" and marks it destructive.
    "merge_branch": "merges a development branch into production, applying its migrations to the production database",
}
# Tools that change the database with SQL the call doesn't show.
WRITE_TOOLS: dict[str, str] = {
    "migrate-dev": "creates and applies a migration",  # Prisma's local MCP server
}
# Neon applies migration_sql to the parent branch unless apply_changes is false.
MIGRATION_TOOLS = frozenset({"complete_database_migration"})
# explain_query (Postgres MCP Pro) and explain_sql_statement (Neon): EXPLAIN
# ANALYZE runs the statement. Both default analyze to false.
EXPLAIN_TOOLS = frozenset({"explain_query", "explain_sql_statement"})


@dataclass(frozen=True)
class ToolCall:
    kind: Literal["sql", "destructive_tool", "write_tool", "unusable"]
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
    target = _target(server, base, arguments)
    if base in EXPLAIN_TOOLS:
        return _explain_call(arguments, target)
    if base in MIGRATION_TOOLS:
        if arguments is not None and _is_false(arguments.get("apply_changes"), default=True):
            return None  # only deletes the temporary branch
        return _sql_call(arguments, ("migration_sql", "migrationSql"), target)
    if base in SPECIFIC_SQL_TOOLS or base.startswith("execute_sql_"):
        return _sql_call(arguments, SQL_ARGUMENTS, target)
    if base in GENERIC_SQL_TOOLS and hinted:
        call = _sql_call(arguments, SQL_ARGUMENTS, target)
        if call.kind == "sql":
            return call
        # Without readable SQL a generic name ("query") isn't evidence of SQL,
        # except on a Postgres server given an SQL argument it can't read.
        postgres = any(hint in server.lower() for hint in POSTGRES_HINTS)
        given = arguments is None or any(key in arguments for key in SQL_ARGUMENTS)
        return call if postgres and given else None
    if base in DESTRUCTIVE_TOOLS and hinted:
        return ToolCall("destructive_tool", (), target, DESTRUCTIVE_TOOLS[base])
    if base in WRITE_TOOLS and hinted:
        return ToolCall("write_tool", (), target, WRITE_TOOLS[base])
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
    if _is_false(arguments.get("analyze"), default=False):
        return ToolCall("sql", tuple(f"EXPLAIN {sql}" for sql in call.sql), target)
    # EXPLAIN ANALYZE runs the statement, so it's classified as the statement.
    return call


def _is_false(value: object, default: bool) -> bool:
    """A flag the tool reads as false; a missing one (None) takes the tool's default."""
    if value is None:
        return not default
    if value is False or (isinstance(value, (int, float)) and value == 0):
        return True
    return isinstance(value, str) and value.strip().lower() in ("false", "no", "off", "0", "")


def _project_id(arguments: dict[str, Any] | None) -> str | None:
    if not arguments:
        return None
    for key in ("project_id", "projectId", "project_ref", "projectRef"):
        value = arguments.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _target(server: str, base: str, arguments: dict[str, Any] | None) -> Target:
    """A Supabase or Neon project only when the server's name says so: another
    server's project_id must never match a supabase:* or neon:* development mark."""
    project = _project_id(arguments)
    name = server.lower()
    if project:
        if "supabase" in name:
            return supabase_target(project)
        if "neon" in name:
            return neon_target(project)
    return mcp_target(server)
