"""Three-way SQL classifier (spec section 4.3, ADR-0003).

SQL is parsed with libpg_query, PostgreSQL's own parser, through pglast. Every
node of every statement is visited, and the most severe class wins:

- read:        SELECT, VALUES, TABLE, SHOW, EXPLAIN without ANALYZE, using
               only functions on the read-only list
- write:       any other change (asks, or runs on a development database)
- destructive: DROP, TRUNCATE, DELETE or UPDATE of every row, DROP COLUMN,
               COPY to a program or a server file, and escape functions
- unknown:     nothing could be parsed (empty, not SQL, too large)

The parse tree is read as JSON (much faster than pglast's Python objects on
large migrations) and walked without recursion.
"""

from __future__ import annotations

import gc
import json
import math
import re
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Literal

from pglast import parser

from .functions import READ_FUNCTIONS, SAFE_SETTINGS, escape_effect, is_escape

Cls = Literal["read", "write", "destructive", "unknown"]
RANK: dict[str, int] = {"read": 0, "write": 1, "unknown": 2, "destructive": 3}
MAX_SQL_CHARS = 1_000_000

Node = dict[str, Any]


@dataclass(frozen=True)
class Effect:
    severity: Cls
    text: str


@dataclass(frozen=True)
class SqlResult:
    cls: Cls
    effects: tuple[Effect, ...]
    kinds: tuple[str, ...]
    fingerprint: str | None
    error: str | None


def classify_sql(sql: str) -> SqlResult:
    """Classify one SQL text, which may hold several statements."""
    # A large migration's parse tree is millions of small dicts and lists with
    # no reference cycles. Pausing the cycle collector keeps a 1 MB input
    # under a second instead of several.
    enabled = gc.isenabled()
    gc.disable()
    try:
        return _classify(sql)
    finally:
        if enabled:
            gc.enable()


def _classify(sql: str) -> SqlResult:
    if not isinstance(sql, str):
        return _unknown("the SQL isn't text")
    if len(sql) > MAX_SQL_CHARS:
        return _unknown(
            f"too large to check ({len(sql):,} characters; the limit is {MAX_SQL_CHARS:,})"
        )
    if "\x00" in sql:
        return _unknown("contains a NUL character, which hides the rest of the SQL")
    try:
        sql.encode("utf-8")
    except UnicodeEncodeError:
        return _unknown("isn't valid text (UTF-8)")
    try:
        statements = _parse(sql)
    except parser.ParseError as exc:
        return _classify_pieces(sql, f"can't parse the SQL: {exc}")
    except (RecursionError, ValueError, MemoryError) as exc:
        return _unknown(f"can't parse the SQL: {type(exc).__name__}")
    if not statements:
        return _unknown("there is no SQL statement in it")
    return _combine([_classify_statement(stmt) for stmt in statements], _fingerprint(sql), None)


def _parse(sql: str) -> list[Node]:
    tree = json.loads(parser.parse_sql_json(sql))
    return [entry["stmt"] for entry in tree.get("stmts", []) if "stmt" in entry]


def _unknown(error: str) -> SqlResult:
    return SqlResult("unknown", (Effect("unknown", f"can't be checked: {error}"),), (), None, error)


def _fingerprint(sql: str) -> str | None:
    try:
        return str(parser.fingerprint(sql))
    except Exception:  # noqa: BLE001 - a fingerprint is optional
        return None


@dataclass
class _Statement:
    kind: str
    cls: Cls
    effects: list[Effect]


def _combine(statements: Iterable[_Statement], fingerprint: str | None, error: str | None) -> SqlResult:
    cls: Cls = "read"
    effects: dict[Effect, None] = {}
    kinds: list[str] = []
    for statement in statements:
        if RANK[statement.cls] > RANK[cls]:
            cls = statement.cls
        effects.update(dict.fromkeys(statement.effects))
        if statement.kind:
            kinds.append(statement.kind)
    ordered = sorted(effects, key=lambda effect: -RANK[effect.severity])
    return SqlResult(cls, tuple(ordered), tuple(kinds), fingerprint, error)


def _classify_pieces(sql: str, error: str) -> SqlResult:
    """The whole text didn't parse: check each statement on its own, so a
    readable DROP before a broken tail is still seen (some servers split
    statements themselves and run the good ones)."""
    pieces = _split(sql)
    if not pieces:
        return _unknown(error)
    found: list[_Statement] = []
    for piece in pieces:
        try:
            statements = _parse(piece)
        except Exception:  # noqa: BLE001 - this piece is unreadable
            found.append(_Statement("", "unknown", [Effect("unknown", f"can't be checked: {error}")]))
            continue
        found.extend(_classify_statement(stmt) for stmt in statements)
    if not found:
        return _unknown(error)
    return _combine(found, None, error)


def _split(sql: str) -> list[str]:
    """Split on the semicolons the SQL scanner sees (not those in strings or comments)."""
    try:
        tokens = parser.scan(sql)
    except Exception:  # noqa: BLE001 - e.g. an unterminated string
        return []
    pieces: list[str] = []
    start = 0
    for token in tokens:  # pglast gives character offsets, end inclusive
        if token.name == "ASCII_59":
            pieces.append(sql[start : token.start])
            start = token.end + 1
    pieces.append(sql[start:])
    return [piece for piece in pieces if piece.strip()]


# ---------------------------------------------------------------------------
# One statement


def _classify_statement(stmt: Node) -> _Statement:
    kind = next(iter(stmt), "")
    state = _Walk()
    state.visit(stmt)
    return _Statement(kind, state.cls, state.effects)


_READ_STATEMENTS = {"SelectStmt", "VariableShowStmt", "ExplainStmt"}
_CAMEL = re.compile(r"(?<=[a-z])(?=[A-Z])")


class _Walk:
    def __init__(self) -> None:
        self.cls: Cls = "read"
        self.effects: list[Effect] = []

    def bump(self, cls: Cls, text: str) -> None:
        if RANK[cls] > RANK[self.cls]:
            self.cls = cls
        effect = Effect(cls, text)
        if effect not in self.effects:
            self.effects.append(effect)

    def visit(self, root: Node) -> None:
        # Iterative, and tuned: a 1 MB migration has hundreds of thousands of nodes.
        stack: list[tuple[Any, str]] = [(root, "")]
        pop, push = stack.pop, stack.append
        while stack:
            value, parent = pop()
            if type(value) is list:
                for item in value:
                    if type(item) is dict:
                        push((item, parent))
                continue
            for key, child in value.items():
                kind = type(child)
                if kind is dict:
                    if "A" <= key[0] <= "Z":
                        if self.node(key, child, parent):
                            push((child, key))
                    else:
                        push((child, parent))
                elif kind is list:
                    push((child, parent))

    def node(self, kind: str, fields: Node, parent: str) -> bool:
        """Apply the rule for one node. Returns whether to look inside it."""
        handler = _HANDLERS.get(kind)
        if handler is not None:
            return handler(self, fields, parent) is not False
        if kind[-4:] != "Stmt" or kind in _READ_STATEMENTS:
            return True
        if kind.startswith("Drop"):
            self.bump("destructive", _drop_other(kind, fields))
        else:
            words = _CAMEL.sub(" ", kind[: -len("Stmt")]).upper()
            self.bump("write", f"runs a {words} statement")
        return True

    # Statements -------------------------------------------------------------

    def _ExplainStmt(self, fields: Node, parent: str) -> bool:
        # EXPLAIN only plans the query; EXPLAIN ANALYZE also runs it.
        return any(_option_on(option, "analyze") for option in fields.get("options", []))

    def _SelectStmt(self, fields: Node, parent: str) -> None:
        if "intoClause" in fields:
            rel = _relname(fields["intoClause"].get("IntoClause", {}).get("rel"))
            self.bump("write", f"creates table {rel} from a query")
        if "lockingClause" in fields:
            self.bump("write", "locks rows until the transaction ends (FOR UPDATE / FOR SHARE)")

    def _InsertStmt(self, fields: Node, parent: str) -> None:
        rel = _relname(fields.get("relation"))
        conflict = fields.get("onConflictClause", {}).get("OnConflictClause", {})
        if conflict.get("action") == "ONCONFLICT_UPDATE":
            self.bump("write", f"adds or changes rows in {rel}")
        else:
            self.bump("write", f"adds rows to {rel}")

    def _DeleteStmt(self, fields: Node, parent: str) -> None:
        rel = _relname(fields.get("relation"))
        scope = _row_scope(fields.get("whereClause"))
        if scope == "every":
            self.bump("destructive", f"deletes every row in {rel}")
        elif scope == "unlooked":
            self.bump("destructive", f"can delete every row in {rel}: its WHERE doesn't look at the rows")
        else:
            self.bump("write", f"deletes rows from {rel}")

    def _UpdateStmt(self, fields: Node, parent: str) -> None:
        rel = _relname(fields.get("relation"))
        scope = _row_scope(fields.get("whereClause"))
        if scope == "every":
            self.bump("destructive", f"changes every row in {rel}")
        elif scope == "unlooked":
            self.bump("destructive", f"can change every row in {rel}: its WHERE doesn't look at the rows")
        else:
            self.bump("write", f"changes rows in {rel}")

    def _MergeStmt(self, fields: Node, parent: str) -> None:
        rel = _relname(fields.get("relation"))
        self.bump("write", f"merges rows into {rel} (it can add, change or delete rows)")

    def _DropStmt(self, fields: Node, parent: str) -> None:
        kind = str(fields.get("removeType", "OBJECT_UNKNOWN"))[len("OBJECT_") :]
        word = {"MATVIEW": "materialized view", "FOREIGN_TABLE": "foreign table"}.get(
            kind, kind.lower().replace("_", " ")
        )
        cascade = fields.get("behavior") == "DROP_CASCADE"
        names = [_object_name(obj) for obj in fields.get("objects", [])] or [""]
        for name in names:
            label = f"{word} {name}".strip()
            if word in ("table", "foreign table", "materialized view"):
                text = f"deletes {label} and every row in it"
            elif word == "schema":
                text = f"deletes {label}" + (" and everything in it" if cascade else "")
            else:
                text = f"deletes {label}"
            if cascade and word != "schema":
                text += ", and everything that depends on it (CASCADE)"
            self.bump("destructive", text)

    def _TruncateStmt(self, fields: Node, parent: str) -> None:
        for rel in fields.get("relations", []) or [None]:
            self.bump("destructive", f"deletes every row in {_relname(rel)}")

    def _DropdbStmt(self, fields: Node, parent: str) -> None:
        self.bump("destructive", f"deletes database {fields.get('dbname', '')} and all its data")

    def _DropRoleStmt(self, fields: Node, parent: str) -> None:
        for role in fields.get("roles", []):
            self.bump("destructive", f"deletes role {_role_name(role)}")

    def _DropOwnedStmt(self, fields: Node, parent: str) -> None:
        for role in fields.get("roles", []):
            self.bump("destructive", f"deletes everything owned by {_role_name(role)}")

    def _AlterTableStmt(self, fields: Node, parent: str) -> None:
        rel = _relname(fields.get("relation"))
        changed = False
        for cmd in fields.get("cmds", []):
            command = cmd.get("AlterTableCmd", {})
            if command.get("subtype") == "AT_DropColumn":
                column = command.get("name", "")
                self.bump("destructive", f"deletes column {column} from {rel} and the data in it")
            else:
                changed = True
        if changed or not fields.get("cmds"):
            self.bump("write", f"changes the structure of {rel}")

    def _CopyStmt(self, fields: Node, parent: str) -> None:
        rel = _relname(fields.get("relation")) if "relation" in fields else "a query"
        if fields.get("is_program"):
            self.bump("destructive", "runs a shell command on the database server (COPY ... PROGRAM)")
        elif fields.get("is_from"):
            where = " from a file on the database server" if fields.get("filename") else ""
            self.bump("write", f"loads rows into {rel}{where}")
        elif fields.get("filename"):
            self.bump("destructive", "writes a file on the database server (COPY ... TO a file)")
        else:
            self.bump("write", f"copies data out of {rel}")

    def _VariableSetStmt(self, fields: Node, parent: str) -> None:
        name = str(fields.get("name", "")).lower()
        if fields.get("kind") == "VAR_RESET_ALL":
            self.bump("write", "resets every session setting")
        elif name not in SAFE_SETTINGS:
            self.bump("write", f"changes the session setting {name or 'unknown'}")

    def _TransactionStmt(self, fields: Node, parent: str) -> None:
        kind = str(fields.get("kind", "TRANS_STMT_")).removeprefix("TRANS_STMT_")
        self.bump("write", f"controls a transaction ({kind.replace('_', ' ')})")

    def _DoStmt(self, fields: Node, parent: str) -> None:
        options = _def_options(fields.get("args", []))
        body = options.get("as")
        language = options.get("language", "plpgsql").lower()
        inner = _plpgsql_body(body) if language == "plpgsql" and body is not None else None
        if inner is None:
            self.bump("write", "runs a code block (DO) that AI Guardian can't see into")
            return
        self.bump("write", "runs a code block (DO)")
        for statement in inner:
            for effect in statement.effects:
                self.bump(effect.severity, effect.text)

    def _CreateFunctionStmt(self, fields: Node, parent: str) -> None:
        # The body runs later, when the function is called; a call can't show
        # what it does, so a destructive body makes creating it destructive.
        self.bump("write", "runs a CREATE FUNCTION statement")
        options = _def_options(fields.get("options", []))
        body = options.get("as")
        language = options.get("language", "").lower()
        if body is None or language not in ("plpgsql", "sql"):
            return  # a BEGIN ATOMIC body is walked as statements
        inner = (_plpgsql_body(body) or []) if language == "plpgsql" else _statements_of(body)
        what = "procedure" if fields.get("is_procedure") else "function"
        name = ".".join(_strings(fields.get("funcname", []))) or "a function"
        for statement in inner:
            for effect in statement.effects:
                if effect.severity == "destructive":
                    self.bump("destructive", f"creates {what} {name}(), which {effect.text} when it runs")

    def _CallStmt(self, fields: Node, parent: str) -> None:
        call = fields.get("funccall", {}).get("FuncCall", {})
        self.bump("write", f"runs procedure {_func_name(call)}")

    def _PrepareStmt(self, fields: Node, parent: str) -> None:
        self.bump("write", f"prepares statement {fields.get('name', '')} to run later")

    def _ExecuteStmt(self, fields: Node, parent: str) -> None:
        self.bump("write", f"runs prepared statement {fields.get('name', '')}, whose SQL isn't shown")

    # Expressions -------------------------------------------------------------

    def _FuncCall(self, fields: Node, parent: str) -> None:
        if parent == "CallStmt":
            return
        parts = [part.lower() for part in _strings(fields.get("funcname", []))]
        if not parts:
            return
        name, schema = parts[-1], (parts[-2] if len(parts) > 1 else None)
        if is_escape(name):
            self.bump("destructive", escape_effect(name))
        elif schema not in (None, "pg_catalog") or name not in READ_FUNCTIONS:
            self.bump("write", f"calls {'.'.join(parts)}(), which isn't on AI Guardian's read-only list")


_HANDLERS = {
    name[1:]: function
    for name, function in vars(_Walk).items()
    if name.startswith("_") and name[1:2].isupper() and callable(function)
}

# ---------------------------------------------------------------------------
# PL/pgSQL: DO blocks and function bodies

_DYNAMIC = frozenset({"PLpgSQL_stmt_dynexecute", "PLpgSQL_stmt_dynfors"})
_ASSIGN_TARGET = re.compile(r"^\s*[\w.\"\[\]]+\s*:?=\s*", re.S)
_PLACEHOLDER = '"<computed>"'
_FORMAT_SPEC = re.compile(r"%%|%(?:\d+\$)?-?\d*([ILs])")
_UNREADABLE_DYNAMIC = "runs SQL put together while the code runs (EXECUTE), which AI Guardian can't read"


def _plpgsql_body(body: str) -> list[_Statement] | None:
    """The statements a PL/pgSQL body runs, classified; None when it can't be parsed."""
    tag = "guardian"
    while f"${tag}$" in body:
        tag += "_"
    source = f"CREATE FUNCTION guardian_body() RETURNS SETOF record LANGUAGE plpgsql AS ${tag}${body}${tag}$"
    try:
        tree = json.loads(parser.parse_plpgsql_json(source))
    except Exception:  # noqa: BLE001 - unreadable code is handled by the caller
        return None
    found: list[_Statement] = []
    stack: list[tuple[Any, str, str]] = [(tree, "", "")]
    while stack:
        value, statement, field_name = stack.pop()
        if isinstance(value, list):
            stack.extend((item, statement, field_name) for item in value)
            continue
        if not isinstance(value, dict):
            continue
        for key, child in value.items():
            if key == "PLpgSQL_expr" and isinstance(child, dict):
                dynamic = field_name == "dynquery" or (statement in _DYNAMIC and field_name == "query")
                found.extend(_plpgsql_expression(child, dynamic))
            elif isinstance(child, (dict, list)):
                if key.startswith("PLpgSQL_stmt"):
                    stack.append((child, key, ""))
                else:
                    stack.append((child, statement, key))
    return found


def _plpgsql_expression(expr: Node, dynamic: bool) -> list[_Statement]:
    query = expr.get("query")
    if not isinstance(query, str) or not query.strip():
        return []
    mode = expr.get("parseMode", 0)
    if mode == 0:  # a whole SQL statement
        found = _statements_of(query)
    else:  # an expression; an assignment's target is dropped (x := ...)
        found = _statements_of("SELECT " + (_ASSIGN_TARGET.sub("", query, count=1) if mode >= 3 else query))
    if dynamic:
        found.extend(_dynamic_statements(query))
    return found


def _statements_of(text: str) -> list[_Statement]:
    try:
        statements = _parse(text)
    except Exception:  # noqa: BLE001
        return [_Statement("", "unknown", [Effect("unknown", "can't be checked: part of the code can't be read")])]
    return [_classify_statement(stmt) for stmt in statements]


def _dynamic_statements(expression: str) -> list[_Statement]:
    """EXECUTE 'DROP TABLE ' || name: the text with each computed piece read as
    a name still shows the verb. Text with no verb to read is unknown."""
    template = _template_of(expression)
    if template is not None:
        try:
            statements = _parse(template)
        except Exception:  # noqa: BLE001
            statements = []
        if statements:
            return [_classify_statement(stmt) for stmt in statements]
    return [_Statement("", "unknown", [Effect("unknown", _UNREADABLE_DYNAMIC)])]


def _template_of(expression: str) -> str | None:
    try:
        value = _parse("SELECT " + expression)[0]["SelectStmt"]["targetList"][0]["ResTarget"]["val"]
        text = _template(value)
    except (parser.ParseError, KeyError, IndexError, TypeError, RecursionError):
        return None
    return text if text.strip() and text != _PLACEHOLDER else None


def _template(node: Any) -> str:
    if not isinstance(node, dict):
        return _PLACEHOLDER
    if "A_Const" in node:
        sval = node["A_Const"].get("sval")
        return str(sval.get("sval", "")) if isinstance(sval, dict) else _PLACEHOLDER
    if "TypeCast" in node:
        return _template(node["TypeCast"].get("arg"))
    if "A_Expr" in node:
        expr = node["A_Expr"]
        if list(_strings(expr.get("name", []))) == ["||"]:
            return _template(expr.get("lexpr")) + _template(expr.get("rexpr"))
        return _PLACEHOLDER
    if "FuncCall" in node:
        call = node["FuncCall"]
        name = [part.lower() for part in _strings(call.get("funcname", []))][-1:]
        args = call.get("args") or []
        if name == ["format"] and args and isinstance(args[0], dict) and "A_Const" in args[0]:
            return _FORMAT_SPEC.sub(_format_placeholder, _template(args[0]))
        if name == ["concat"]:
            return "".join(_template(arg) for arg in args)
    return _PLACEHOLDER


def _format_placeholder(match: re.Match[str]) -> str:
    if match.group(0) == "%%":
        return "%"
    return "'<computed>'" if match.group(1) == "L" else _PLACEHOLDER


def _def_options(items: Any) -> dict[str, str]:
    """DO and CREATE FUNCTION options (language, as) as plain text."""
    options: dict[str, str] = {}
    for item in items or []:
        element = item.get("DefElem", {}) if isinstance(item, dict) else {}
        name, arg = element.get("defname"), element.get("arg")
        if not isinstance(name, str) or not isinstance(arg, dict):
            continue
        if "String" in arg:
            options[name] = str(arg["String"].get("sval", ""))
        elif "List" in arg:
            strings = list(_strings(arg["List"].get("items", [])))
            if strings:
                options[name] = strings[0]
    return options


# ---------------------------------------------------------------------------
# Helpers


def _strings(items: Iterable[Any]) -> Iterator[str]:
    for item in items:
        if isinstance(item, dict) and "String" in item:
            yield str(item["String"].get("sval", ""))


def _relname(node: Any) -> str:
    if not isinstance(node, dict):
        return "a table"
    rel = node.get("RangeVar", node)
    parts = [rel.get("schemaname"), rel.get("relname")]
    name = ".".join(str(part) for part in parts if part)
    return name or "a table"


def _object_name(obj: Any) -> str:
    if not isinstance(obj, dict):
        return ""
    if "List" in obj:
        return ".".join(_strings(obj["List"].get("items", [])))
    if "String" in obj:
        return str(obj["String"].get("sval", ""))
    if "ObjectWithArgs" in obj:
        return ".".join(_strings(obj["ObjectWithArgs"].get("objname", [])))
    if "TypeName" in obj:
        return ".".join(_strings(obj["TypeName"].get("names", [])))
    return ""


def _role_name(role: Any) -> str:
    spec = role.get("RoleSpec", {}) if isinstance(role, dict) else {}
    return str(spec.get("rolename") or spec.get("roletype", "a role")).replace("ROLESPEC_", "").lower()


def _func_name(call: Node) -> str:
    return ".".join(_strings(call.get("funcname", []))) or "a procedure"


def _drop_other(kind: str, fields: Node) -> str:
    words = _CAMEL.sub(" ", kind[len("Drop") : -len("Stmt")]).lower() or "an object"
    name = fields.get("tablespacename") or fields.get("subname") or fields.get("servername") or ""
    return f"deletes {words} {name}".strip()


def _option_on(option: Any, name: str) -> bool:
    """Whether an EXPLAIN option like ANALYZE is on: present and not false/off/0."""
    elem = option.get("DefElem", {}) if isinstance(option, dict) else {}
    if elem.get("defname") != name:
        return False
    arg = elem.get("arg")
    if arg is None:
        return True
    value = _const(arg)
    if value is None:
        return True
    kind, raw = value
    if kind == "str":
        return str(raw).lower() not in ("false", "off", "no", "0", "f", "n")
    if kind in ("num", "bool"):
        return bool(raw)
    return True


def _const(node: Any) -> tuple[str, Any] | None:
    """A constant's kind ("num", "str", "bool", "null") and value, or None."""
    if not isinstance(node, dict):
        return None
    if "A_Const" in node:
        const = node["A_Const"]
        if const.get("isnull"):
            return ("null", None)
        if "ival" in const:
            return ("num", const["ival"].get("ival", 0))
        if "fval" in const:
            try:
                return ("num", float(const["fval"].get("fval", "0")))
            except ValueError:
                return None
        if "sval" in const:
            return ("str", const["sval"].get("sval", ""))
        if "boolval" in const:
            return ("bool", bool(const["boolval"].get("boolval", False)))
        return None
    if "String" in node:
        return ("str", node["String"].get("sval", ""))
    if "Integer" in node:
        return ("num", node["Integer"].get("ival", 0))
    if "Boolean" in node:
        return ("bool", bool(node["Boolean"].get("boolval", False)))
    if "TypeCast" in node:
        cast = node["TypeCast"]
        inner = _const(cast.get("arg"))
        type_name = cast.get("typeName", {})
        type_name = type_name.get("TypeName", type_name)
        names = list(_strings(type_name.get("names", [])))
        if inner is None or not names:
            return None
        if names[-1].lower() in ("bool", "boolean"):
            kind, raw = inner
            if kind == "bool":
                return inner
            if kind == "str":
                text = str(raw).strip().lower()
                if text in ("t", "true", "y", "yes", "on", "1"):
                    return ("bool", True)
                if text in ("f", "false", "n", "no", "off", "0"):
                    return ("bool", False)
            if kind == "num" and isinstance(raw, int):
                return ("bool", raw != 0)
            return None
        return inner
    if "A_Expr" in node:
        return _arithmetic(node["A_Expr"])
    if "CoalesceExpr" in node:
        for arg in node["CoalesceExpr"].get("args", []):
            value = _const(arg)
            if value is None:
                return None  # depends on the row
            if value[0] != "null":
                return value
        return ("null", None)
    return None


def _arithmetic(expr: dict) -> tuple[str, Any] | None:
    """2+2, -x, 7/2 (integer division, as in PostgreSQL) on constant numbers."""
    if expr.get("kind") != "AEXPR_OP":
        return None
    ops = list(_strings(expr.get("name", [])))
    op = ops[-1] if ops else ""
    if op not in ("+", "-", "*", "/", "%"):
        return None
    right = _const(expr.get("rexpr"))
    if right is None or right[0] != "num":
        return None
    if expr.get("lexpr") is None:
        return ("num", -right[1]) if op == "-" else right if op == "+" else None
    left = _const(expr.get("lexpr"))
    if left is None or left[0] != "num":
        return None
    a, b = left[1], right[1]
    if op == "+":
        return ("num", a + b)
    if op == "-":
        return ("num", a - b)
    if op == "*":
        return ("num", a * b)
    if b == 0:
        return None  # an error in PostgreSQL, not a match
    if isinstance(a, int) and isinstance(b, int):
        quotient = abs(a) // abs(b) * (1 if (a >= 0) == (b >= 0) else -1)
        return ("num", quotient if op == "/" else a - b * quotient)
    return ("num", a / b if op == "/" else math.fmod(a, b))


_COMPARE = {
    "=": lambda a, b: a == b,
    "<>": lambda a, b: a != b,
    "!=": lambda a, b: a != b,
    "<": lambda a, b: a < b,
    ">": lambda a, b: a > b,
    "<=": lambda a, b: a <= b,
    ">=": lambda a, b: a >= b,
}


def _truth(node: Any) -> bool | None:
    """True or False when a condition is constant, None when it depends on the row."""
    if not isinstance(node, dict):
        return None
    value = _const(node)
    if value is not None:
        return value[1] if value[0] == "bool" else None
    if "BoolExpr" in node:
        expr = node["BoolExpr"]
        args = [_truth(arg) for arg in expr.get("args", [])]
        op = expr.get("boolop")
        if op == "AND_EXPR":
            if args and all(arg is True for arg in args):
                return True
            return False if any(arg is False for arg in args) else None
        if op == "OR_EXPR":
            if any(arg is True for arg in args):
                return True
            return False if args and all(arg is False for arg in args) else None
        if op == "NOT_EXPR" and args and args[0] is not None:
            return not args[0]
        return None
    if "A_Expr" in node:
        expr = node["A_Expr"]
        if expr.get("kind") != "AEXPR_OP":
            return None
        ops = list(_strings(expr.get("name", [])))
        op = ops[-1] if ops else ""
        left, right = expr.get("lexpr"), expr.get("rexpr")
        if (
            op == "="
            and isinstance(left, dict)
            and isinstance(right, dict)
            and "ColumnRef" in left
            and "ColumnRef" in right
            and left["ColumnRef"].get("fields") == right["ColumnRef"].get("fields")
        ):
            return True  # id = id matches every row where id is set
        a, b = _const(left), _const(right)
        if a is None or b is None or a[0] != b[0] or a[0] not in ("num", "str", "bool"):
            return None
        if a[0] == "str" and op not in ("=", "<>", "!="):
            return None  # string order depends on the collation
        compare = _COMPARE.get(op)
        return compare(a[1], b[1]) if compare else None
    if "BooleanTest" in node:
        test = node["BooleanTest"]
        constant = _const(test.get("arg"))
        if constant is not None and constant[0] == "null":
            state: bool | str = "null"
        else:
            truth = _truth(test.get("arg"))
            if truth is None:
                return None
            state = truth
        return {
            "IS_TRUE": state is True,
            "IS_NOT_TRUE": state is not True,
            "IS_FALSE": state is False,
            "IS_NOT_FALSE": state is not False,
            "IS_UNKNOWN": state == "null",
            "IS_NOT_UNKNOWN": state != "null",
        }.get(test.get("booltesttype"))
    if "NullTest" in node:
        test = node["NullTest"]
        value = _const(test.get("arg"))
        if value is None:
            return None
        is_null = value[0] == "null"
        return is_null if test.get("nulltesttype") == "IS_NULL" else not is_null
    return None


def _row_scope(where: Any) -> Literal["every", "unlooked", "some"]:
    """Which rows a DELETE or UPDATE touches.

    "every": no WHERE, or one that is always true. "unlooked": a WHERE that
    never mentions a column, so it matches every row or none, and AI Guardian
    can't tell which (length('abc') > 0, EXISTS (SELECT 1)). "some": anything
    that looks at the rows, or that is provably false.
    """
    if where is None:
        return "every"
    try:
        truth = _truth(where)
    except RecursionError:  # absurdly deep nesting: treat it as row-dependent (still asks)
        return "some"
    if truth is not None:
        return "every" if truth else "some"
    return "some" if _looks_at_rows(where) else "unlooked"


def _looks_at_rows(where: Any) -> bool:
    """True when a condition mentions a column anywhere, subqueries included,
    or is WHERE CURRENT OF a cursor. Walks without recursion."""
    stack = [where]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if "ColumnRef" in node or "CurrentOfExpr" in node:
                return True
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return False
