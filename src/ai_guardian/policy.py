"""Conservative request policy for a limited set of MCP tools."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from pglast import ast, parse_sql
from pglast.enums import SetOperation

from .review import RULES, digest, load_json, read_text

PATH_ARGS = {
    "read_file": ("path",), "read_text_file": ("path",),
    "read_multiple_files": ("paths",), "list_directory": ("path",),
    "list_directory_with_sizes": ("path",), "directory_tree": ("path",),
    "get_file_info": ("path",), "search_files": ("path",),
    "write_file": ("path",), "edit_file": ("path",),
    "create_directory": ("path",), "move_file": ("source", "destination"),
}
READ_TOOLS = {"read_file", "read_text_file", "read_multiple_files", "list_directory",
              "list_directory_with_sizes", "directory_tree", "get_file_info", "search_files"}
EXTRA_ARGS = {"write_file": {"content"}, "edit_file": {"edits", "dryRun"},
              "search_files": {"pattern", "excludePatterns"},
              "directory_tree": {"excludePatterns"}}


def within(raw: object, roots: list[str]) -> bool:
    if not isinstance(raw, str) or not raw or "\x00" in raw or "%" in raw:
        return False
    path = Path(raw)
    if not path.is_absolute() or ".." in path.parts:
        return False
    # Reject symlinks on the requested path. This cannot remove TOCTOU races.
    try:
        if any(p.is_symlink() for p in [path, *path.parents]):
            return False
        resolved = path.resolve()
        for root in roots:
            root_path = Path(root)
            if (not root_path.is_absolute() or not root_path.is_dir()
                or any(p.is_symlink() for p in [root_path, *root_path.parents])):
                continue
            if resolved.is_relative_to(root_path):
                return True
        return False
    except (OSError, RuntimeError, ValueError):
        return False


SQL_NODES = {"SelectStmt", "ResTarget", "ColumnRef", "String", "A_Star", "RangeVar",
             "A_Expr", "A_Const", "Integer", "Float", "Boolean", "BoolExpr",
             "NullTest", "SortBy"}
SQL_OPERATORS = {"=", "<>", "!=", "<", ">", "<=", ">="}


def sql_allowed(sql: object, cap: int) -> bool:
    if not isinstance(sql, str) or len(sql) > 16_000 or not 0 < cap <= 10000:
        return False
    try:
        statements = parse_sql(sql)
        if len(statements) != 1 or not isinstance(statements[0].stmt, ast.SelectStmt):
            return False
        stmt = statements[0].stmt
        if stmt.op != SetOperation.SETOP_NONE or stmt.withClause or stmt.intoClause:
            return False
        limit = stmt.limitCount
        if not isinstance(limit, ast.A_Const) or not isinstance(limit.val, ast.Integer):
            return False
        if not 0 < limit.val.ival <= cap:
            return False
        def validate(node):
            if node is None or isinstance(node, (str, int, float, bool)):
                return True
            if isinstance(node, (tuple, list)):
                return all(validate(v) for v in node)
            if not isinstance(node, ast.Node) or type(node).__name__ not in SQL_NODES:
                return False
            if isinstance(node, ast.SelectStmt):
                if node is not stmt or node.lockingClause or node.withClause or node.intoClause:
                    return False
            if isinstance(node, ast.A_Expr):
                if not node.name or len(node.name) != 1 or node.name[0].sval not in SQL_OPERATORS:
                    return False
            if isinstance(node, ast.RangeVar) and node.catalogname:
                return False
            return all(validate(getattr(node, field)) for field in node)
        return validate(stmt)
    except Exception:
        return False


def make_policy(snapshot: dict, profile: str, root: str | None = None) -> dict:
    if profile not in {"filesystem", "postgres"}:
        raise ValueError("unknown profile")
    if profile == "filesystem":
        if not root or not Path(root).is_absolute() or not Path(root).is_dir():
            raise ValueError("filesystem profile requires an existing absolute root")
        root = str(Path(root).resolve())
    tools = {}
    for tool in snapshot.get("tools", []):
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
            raise ValueError("invalid tool snapshot")
        name = tool["name"]
        if name in tools:
            raise ValueError("duplicate tool name")
        allowed = name in READ_TOOLS if profile == "filesystem" else name in {"execute_sql", "query"}
        description = json.dumps(tool, ensure_ascii=True)
        suspicious = any(re.search(pattern, description, re.I) for _, _, _, pattern in RULES)
        tools[name] = {"allow": allowed and not suspicious, "definition_hash": digest(tool),
                       "suggestion": "suspicious metadata" if suspicious else
                                     "profile default" if allowed else "outside profile"}
    if not tools:
        raise ValueError("snapshot must contain tools")
    return {"version": 1, "profile": profile, "roots": [root] if root else [],
            "sql_limit": 1000, "tools": tools}


def load_policy(path: Path) -> dict:
    policy = load_json(read_text(path))
    if not isinstance(policy, dict) or policy.get("version") != 1:
        raise ValueError("invalid policy version")
    if policy.get("profile") not in {"filesystem", "postgres"}:
        raise ValueError("invalid policy profile")
    roots = policy.get("roots")
    if not isinstance(roots, list) or any(not isinstance(r, str) or not Path(r).is_absolute() for r in roots):
        raise ValueError("invalid roots")
    if policy["profile"] == "filesystem" and not roots:
        raise ValueError("filesystem policy needs roots")
    if type(policy.get("sql_limit")) is not int or not 0 < policy["sql_limit"] <= 10000:
        raise ValueError("invalid SQL limit")
    if not isinstance(policy.get("tools"), dict):
        raise ValueError("invalid tool rules")
    for name, rule in policy["tools"].items():
        if (not isinstance(name, str) or not isinstance(rule, dict)
            or type(rule.get("allow")) is not bool
            or not isinstance(rule.get("definition_hash"), str)
            or len(rule["definition_hash"]) != 64):
            raise ValueError("invalid tool rule")
    return policy


def decide(policy: dict, name: str, arguments: object, observed_hash: str | None) -> tuple[bool, str]:
    rule = policy["tools"].get(name)
    if not rule or not rule["allow"]:
        return False, "tool denied or unknown"
    if not observed_hash or observed_hash != rule["definition_hash"]:
        return False, "tool definition missing or changed"
    if not isinstance(arguments, dict):
        return False, "invalid arguments"
    if policy["profile"] == "filesystem":
        fields = PATH_ARGS.get(name)
        if not fields or set(arguments) - set(fields) - EXTRA_ARGS.get(name, set()):
            return False, "unsupported filesystem arguments"
        for field in fields:
            value = arguments.get(field)
            values = value if field == "paths" and isinstance(value, list) else [value]
            if not values or not all(within(v, policy["roots"]) for v in values):
                return False, "path outside allowed roots or unsupported"
        return True, "path constraints passed"
    if name not in {"execute_sql", "query"} or set(arguments) not in ({"sql"}, {"query"}):
        return False, "unsupported SQL arguments"
    sql = arguments.get("sql", arguments.get("query"))
    return (True, "SQL constraints passed") if sql_allowed(sql, policy["sql_limit"]) else (False, "SQL outside supported read-only subset")
