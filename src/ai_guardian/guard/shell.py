"""Recognise database commands in Bash (spec 4.2 item 3, ADR-0004), and
commands that would loosen AI Guardian itself (ADR-0009).

Only shapes we recognise are classified. A command is split into simple
commands; wrappers (sudo, env, npx, docker exec, ...) are peeled off; the
program decides the class:

- psql -c: the SQL is classified; a read needs every flag on a safe list
- ORM and CLI commands (prisma migrate reset, rails db:drop, ...): a table
- SQL we can't see (psql -f, a pipe into psql, heredocs fed to a shell,
  bash -c, eval, $(...)): "unseen"
- anything else: None (no opinion)
"""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Mapping
from urllib.parse import urlsplit

from .config import guardian_home
from .sql import SqlResult, classify_sql
from .targets import UNKNOWN_TARGET, Target, host_target

ShellCls = Literal["read", "write", "destructive", "unknown", "unseen", "self"]
SHELL_RANK = {"read": 0, "write": 1, "unseen": 2, "unknown": 3, "self": 4, "destructive": 5}


@dataclass(frozen=True)
class ShellCall:
    cls: ShellCls
    target: Target
    effects: tuple[str, ...]
    sql: str | None
    sql_result: SqlResult | None


# Every program name matched below. hooks/guard's QUICK_KEYWORDS must cover
# each one (tests/test_guard_shell.py checks this).
RECOGNISED_TOOLS: frozenset[str] = frozenset(
    {
        "psql", "prisma", "drizzle-kit", "supabase", "dropdb", "createdb", "pg_restore",
        "typeorm", "sequelize", "knex", "rails", "rake", "manage.py", "alembic", "guardian",
    }
)
_DB_TOOLS = RECOGNISED_TOOLS - {"guardian"}

_TOOL_WORD = re.compile(
    r"(?<![\w.-])(?:psql|prisma|drizzle-kit|supabase|dropdb|createdb|pg_restore|typeorm[\w-]*"
    r"|sequelize(?:-cli)?|knex|rails|rake|manage\.py|alembic)(?![\w-])",
    re.I,
)
# Shapes whose real command text we can't read.
_HIDDEN = re.compile(
    r"\$\(|`|(?<![\w-])eval(?![\w-])"
    r"|(?<![\w-])(?:ba|z|da|k|fi)?sh\s+(?:-[A-Za-z]+\s+)*-[A-Za-z]*c(?![\w-])"
    r"|(?<![\w-])su\s+.*\s-c(?![\w-])"
    r"|(?<![\w-])(?:python[\d.]*|node|perl|ruby|php|deno|bun)\s+(?:-[A-Za-z]+\s+)*-(?:c|e|-eval)(?![\w-])",
    re.I,
)
_SELF_TEXT = re.compile(
    r"(?<![\w-])(?:guardian|ai_guardian\.cli)\s+(?:dev|strict|config)(?![\w-])"
    r"|(?<![\w-])plugins?\s+(?:marketplace\s+)?(?:uninstall|disable|remove|rm)\b[^\n]*ai-guardian",
    re.I,
)
_HEREDOC = re.compile(r"<<(?!<)(-?)\s*(?:'([^'\n]*)'|\"([^\"\n]*)\"|\\?([A-Za-z_][\w-]*))")
_SHELLISH = re.compile(
    r"(?<![\w-])(?:ba|z|da|k|fi)?sh(?![\w-])|psql|python|node|ruby|perl|ssh|exec|rails|rake", re.I
)
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PUNCTUATION = ";&|()<>\n"
_KEYWORDS = {"{", "}", "!", "if", "then", "else", "elif", "do", "while", "until", "time"}
_SAFE_READERS = {
    "cat", "less", "more", "head", "tail", "ls", "grep", "rg", "wc", "stat", "file", "jq",
    "tree", "bat", "du", "diff", "cmp", "shasum", "sha256sum", "md5", "md5sum", "realpath",
}
_RUNNERS = {
    "xargs", "parallel", "ssh", "watch", "find", "flock", "su", "script", "entr", "nodemon",
    "docker", "podman", "kubectl", "oc", "env-cmd", "dotenv", "dotenvx", "doppler", "op",
    "infisical", "npm", "pnpm", "yarn", "bun", "npx", "bunx", "uv", "poetry", "pipenv",
}


@dataclass
class _Segment:
    words: list[str] = field(default_factory=list)
    redirects: list[tuple[str, str]] = field(default_factory=list)
    piped_in: bool = False


@dataclass(frozen=True)
class _Found:
    cls: ShellCls
    target: Target
    effects: tuple[str, ...] = ()
    sql: str | None = None
    sql_result: SqlResult | None = None


def inspect_command(
    command: str, home: Path | None = None, env: Mapping[str, str] | None = None
) -> ShellCall | None:
    """What a Bash command does to a database, or None when it isn't a database command."""
    if not isinstance(command, str) or not command.strip():
        return None
    home = home or guardian_home()
    env = os.environ if env is None else env
    markers = _home_markers(home)

    text, code_heredocs = _strip_heredocs(command.replace("\\\n", ""))
    found: list[_Found] = []
    hidden = bool(_HIDDEN.search(text)) or bool(code_heredocs)
    hidden_text = text + "\n" + "\n".join(code_heredocs)
    if hidden:
        if _SELF_TEXT.search(hidden_text) or _mentions(hidden_text, markers):
            found.append(_Found("self", UNKNOWN_TARGET, ("changes AI Guardian's own settings or files",)))
        elif _TOOL_WORD.search(hidden_text):
            found.append(
                _Found("unseen", UNKNOWN_TARGET, ("runs database commands AI Guardian can't see in full",))
            )

    segments = _segments(text)
    if segments is None:  # e.g. an unclosed quote
        if _SELF_TEXT.search(text) or _mentions(text, markers):
            found.append(_Found("self", UNKNOWN_TARGET, ("changes AI Guardian's own settings or files",)))
        elif _TOOL_WORD.search(text):
            found.append(_Found("unseen", UNKNOWN_TARGET, ("runs a command AI Guardian can't read",)))
    else:
        for segment in segments:
            result = _classify_segment(segment, markers, env)
            if result is not None:
                found.append(result)
    if not found:
        return None
    return _combine(found)


def _combine(found: list[_Found]) -> ShellCall:
    worst = max(found, key=lambda item: SHELL_RANK[item.cls])
    effects: dict[str, None] = {}
    for item in sorted(found, key=lambda item: -SHELL_RANK[item.cls]):
        effects.update(dict.fromkeys(item.effects))
    with_sql = [item for item in found if item.sql is not None]
    sql_item = max(with_sql, key=lambda item: SHELL_RANK[item.cls]) if with_sql else None
    return ShellCall(
        worst.cls,
        worst.target,
        tuple(effects),
        sql_item.sql if sql_item else None,
        sql_item.sql_result if sql_item else None,
    )


# ---------------------------------------------------------------------------
# Splitting


def _strip_heredocs(command: str) -> tuple[str, list[str]]:
    """Remove heredoc bodies. Bodies fed to a shell, psql or an interpreter
    are returned separately: they are code we can't see into."""
    lines = command.split("\n")
    kept: list[str] = []
    code: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        kept.append(line)
        index += 1
        for match in _HEREDOC.finditer(line):
            strip_tabs = match.group(1) == "-"
            delimiter = next(group for group in match.groups()[1:] if group is not None)
            body: list[str] = []
            while index < len(lines):
                candidate = lines[index].lstrip("\t") if strip_tabs else lines[index]
                index += 1
                if candidate == delimiter:
                    break
                body.append(lines[index - 1])
            if _SHELLISH.search(line[: match.start()] + line[match.end() :]):
                code.append("\n".join(body))
    return "\n".join(kept), code


def _segments(text: str) -> list[_Segment] | None:
    lexer = shlex.shlex(text, posix=True, punctuation_chars=_PUNCTUATION)
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    lexer.commenters = ""  # shlex would treat a # inside a word as a comment
    try:
        tokens = list(lexer)
    except ValueError:
        return None
    segments: list[_Segment] = []
    current = _Segment()
    redirect: str | None = None
    for token in tokens:
        if redirect is not None:
            current.redirects.append((redirect, token))
            redirect = None
            continue
        if token and all(char in _PUNCTUATION for char in token):
            if "<" in token or ">" in token:
                if current.words and current.words[-1].isdigit():
                    current.words.pop()  # the 2 in 2>&1
                redirect = token
                continue
            segments.append(current)
            current = _Segment(piped_in="|" in token and token != "||")
            continue
        current.words.append(token)
    segments.append(current)
    return [segment for segment in segments if segment.words or segment.redirects]


# ---------------------------------------------------------------------------
# One simple command


def _classify_segment(segment: _Segment, markers: tuple[str, ...], env: Mapping[str, str]) -> _Found | None:
    words = list(segment.words)
    assigns: dict[str, str] = {}
    while words and (words[0] in _KEYWORDS or _ASSIGNMENT.match(words[0])):
        word = words.pop(0)
        if "=" in word and _ASSIGNMENT.match(word):
            key, value = word.split("=", 1)
            assigns[key] = value

    writes_home = any(
        ">" in operator and _mentions(target, markers) for operator, target in segment.redirects
    )
    reads_file = any(operator == "<" for operator, _ in segment.redirects)
    self_found = (
        _Found("self", UNKNOWN_TARGET, ("changes files in AI Guardian's folder",)) if writes_home else None
    )
    words, container = _unwrap(words, assigns)
    if not words:
        return self_found

    program = _program(words[0])
    args = words[1:]
    result: _Found | None = None
    if program == "guardian":
        result = _guardian(args)
    elif program == "claude":
        result = _claude(args)
    elif program == "psql":
        result = _psql(args, assigns, env, container, segment.piped_in or reads_file)
    elif program in _DB_TOOLS:
        result = _tool(program, args, assigns, env, container)
    elif program in _RUNNERS and any(_program(word) in _DB_TOOLS for word in args):
        result = _Found("unseen", UNKNOWN_TARGET, (f"runs a database command through {program}",))

    if result is None and program not in _SAFE_READERS and program != "guardian":
        if any(_mentions(word, markers) for word in args):
            result = _Found("self", UNKNOWN_TARGET, ("changes files in AI Guardian's folder",))
    if self_found is not None and (result is None or SHELL_RANK[result.cls] < SHELL_RANK["self"]):
        return self_found
    return result


def _program(word: str) -> str:
    name = word.rsplit("/", 1)[-1]
    if "@" in name[1:]:
        name = name[: name.index("@", 1)]  # npx prisma@5
    name = name.lower()
    if name.startswith("typeorm"):
        return "typeorm"
    if name == "sequelize-cli":
        return "sequelize"
    if name == "ai-guardian":
        return "guardian"
    return name


def _skip_options(words: list[str], with_value: set[str]) -> list[str]:
    index = 0
    while index < len(words):
        word = words[index]
        if word == "--":
            return words[index + 1 :]
        if not word.startswith("-") or word == "-":
            break
        index += 2 if word in with_value else 1
    return words[index:]


_DOCKER_VALUES = {
    "-e", "--env", "--env-file", "-u", "--user", "-w", "--workdir", "--detach-keys", "--index",
    "--name", "--network", "--net", "-v", "--volume", "-p", "--publish", "--entrypoint",
    "--platform", "-l", "--label", "--mount", "-h", "--hostname", "--add-host",
}


def _unwrap(words: list[str], assigns: dict[str, str]) -> tuple[list[str], str | None]:
    """Peel wrappers off; returns the remaining words and a container name."""
    container: str | None = None
    for _ in range(12):  # wrappers can nest; never loop forever
        if not words:
            break
        program = _program(words[0])
        rest = words[1:]
        if program in ("sudo", "doas"):
            words = _skip_options(rest, {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "--user", "--group"})
        elif program == "env":
            while rest and (rest[0].startswith("-") or _ASSIGNMENT.match(rest[0])):
                if _ASSIGNMENT.match(rest[0]):
                    key, value = rest[0].split("=", 1)
                    assigns[key] = value
                    rest = rest[1:]
                elif rest[0] in ("-u", "--unset", "-C", "--chdir"):
                    rest = rest[2:]
                else:
                    rest = rest[1:]
            words = rest
        elif program in ("time", "nohup", "exec", "command", "builtin", "nice", "ionice", "stdbuf", "caffeinate", "chronic", "unbuffer"):
            words = _skip_options(rest, {"-n", "-c", "-p", "-i", "-o", "-e", "-a"})
        elif program == "timeout":
            rest = _skip_options(rest, {"-s", "--signal", "-k", "--kill-after"})
            words = rest[1:]
        elif program in ("npx", "bunx"):
            words = _skip_options(rest, {"-p", "--package"})
        elif program in ("pnpm", "yarn", "bun"):
            if rest and rest[0] in ("dlx", "exec", "x"):
                words = _skip_options(rest[1:], {"-p", "--package"})
            elif rest and _program(rest[0]) in RECOGNISED_TOOLS:
                words = rest
            else:
                break
        elif program == "npm":
            if rest and rest[0] in ("exec", "x"):
                rest = rest[1:]
                words = rest[rest.index("--") + 1 :] if "--" in rest else _skip_options(rest, {"-p", "--package"})
            else:
                break
        elif program in ("docker", "podman", "docker-compose"):
            if program == "docker-compose":
                rest = ["compose", *rest]
            if rest[:1] in (["exec"], ["run"]):
                rest = rest[1:]
            elif rest[:2] in (["compose", "exec"], ["compose", "run"], ["container", "exec"]):
                rest = rest[2:]
            else:
                break
            rest = _skip_options(rest, _DOCKER_VALUES)
            if not rest:
                return [], container
            container, words = rest[0], rest[1:]
        elif program in ("kubectl", "oc"):
            if "exec" in rest and "--" in rest:
                before = rest[: rest.index("--")]
                pods = [word for word in before[before.index("exec") + 1 :] if not word.startswith("-")]
                container = pods[0] if pods else container
                words = rest[rest.index("--") + 1 :]
            else:
                break
        elif program == "bundle" and rest[:1] == ["exec"]:
            words = rest[1:]
        elif program in ("uv", "poetry", "pipenv", "pdm", "hatch") and rest[:1] == ["run"]:
            words = _skip_options(rest[1:], {"--with", "--python", "-p", "--extra", "--group", "--env-file", "--package"})
        elif program in ("dotenv", "dotenvx", "doppler", "op", "infisical", "env-cmd") and "--" in rest:
            words = rest[rest.index("--") + 1 :]
        elif re.fullmatch(r"python[\d.]*", program):
            rest = _skip_options(rest, {"-X", "-W"}) if rest[:1] != ["-m"] else rest
            if rest[:1] == ["-m"] and len(rest) > 1:
                module = rest[1].lower()
                mapped = {"ai_guardian.cli": "guardian", "ai_guardian": "guardian", "alembic": "alembic", "django": "manage.py"}
                if module not in mapped:
                    break
                words = [mapped[module], *rest[2:]]
            elif rest and _program(rest[0]) == "manage.py":
                words = rest
            else:
                break
        else:
            break
    return words, container


# ---------------------------------------------------------------------------
# Programs


# Settings subcommands that only show the settings: no approval needed.
_GUARDIAN_READ_ONLY = (["dev"], ["dev", "list"], ["strict"], ["strict", "status"])


def _guardian(args: list[str]) -> _Found | None:
    commands = [word for word in args if not word.startswith("-")]
    if [word.lower() for word in commands] in _GUARDIAN_READ_ONLY:
        return None
    if commands and commands[0].lower() in ("dev", "strict", "config"):
        shown = " ".join(["guardian", *args])[:120]
        return _Found("self", UNKNOWN_TARGET, (f"changes AI Guardian's settings ({shown})",))
    return None


def _claude(args: list[str]) -> _Found | None:
    lowered = [word.lower() for word in args]
    if (
        lowered[:1] in (["plugin"], ["plugins"])
        and any(word in ("uninstall", "disable", "remove", "rm") for word in lowered[1:3])
        and any("ai-guardian" in word for word in lowered)
    ):
        return _Found("self", UNKNOWN_TARGET, ("turns AI Guardian off (" + " ".join(["claude", *args])[:120] + ")",))
    return None


# $SQL, ${SQL}, $(cat q.sql) or `cat q.sql` left in psql -c text: the shell fills it in.
_SHELL_EXPANSION = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$\([^)]*\)?|`[^`]*`?")
_PSQL_VALUE_FLAGS = {"-h", "--host", "-p", "--port", "-U", "--username", "-d", "--dbname", "-P", "--pset"}
_PSQL_SAFE_FLAGS = {"-X", "--no-psqlrc", "-A", "--no-align", "-t", "--tuples-only", "-q", "--quiet", "--csv"}
_READ_META = re.compile(r"^\\(?:d[A-Za-z]*\+?|l\+?|conninfo|sf\+?|sv\+?|encoding|echo)(?:\s|$)")


def _psql(
    args: list[str],
    assigns: Mapping[str, str],
    env: Mapping[str, str],
    container: str | None,
    stdin_is_input: bool,
) -> _Found:
    sql: list[str] = []
    meta: list[str] = []
    hidden_input = unsafe = output = missing_value = False
    hosts: list[str] = []
    connections: list[str] = []
    index = 0
    while index < len(args):
        word = args[index]
        value: str | None = None
        name = word
        if word.startswith("--") and "=" in word:
            name, value = word.split("=", 1)
        elif not word.startswith("--") and len(word) > 2 and word[:2] in ("-c", "-f", "-o", "-h", "-p", "-U", "-d", "-P"):
            name, value = word[:2], word[2:]
        takes_value = name in ("-c", "--command", "-f", "--file", "-o", "--output") or name in _PSQL_VALUE_FLAGS
        if takes_value and value is None:
            if index + 1 >= len(args):
                missing_value = True
                break
            value = args[index + 1]
            index += 2
        else:
            index += 1
        if name in ("-c", "--command"):
            (meta if value.lstrip().startswith("\\") else sql).append(value)
        elif name in ("-f", "--file"):
            hidden_input = True
        elif name in ("-o", "--output"):
            output = True
        elif name in ("-h", "--host"):
            hosts.append(value)
        elif name in ("-d", "--dbname"):
            connections.append(value)
        elif name in _PSQL_VALUE_FLAGS:
            pass
        elif name in _PSQL_SAFE_FLAGS or re.fullmatch(r"-[XAtq]+", name):
            pass
        elif name.startswith("-") and name != "-":
            unsafe = True
        else:
            connections.append(name)

    target = _pg_target(hosts, connections, assigns, env, container)
    if missing_value:
        return _Found("unseen", target, ("runs psql with arguments AI Guardian can't read",))
    if not sql and not meta:
        return _Found("unseen", target, ("runs SQL from a file or input that AI Guardian can't see",))

    found = _Found("read", target)
    if sql:
        text = ";\n".join(sql)
        result = classify_sql(text)
        cls: ShellCls = result.cls
        expansion = _SHELL_EXPANSION.search(text)
        if cls == "unknown" and expansion:
            shown = expansion.group(0)[:40]
            effect = f"the SQL comes from the shell ({shown}), so AI Guardian can't see it"
            found = _Found("unseen", target, (effect,), text, result)
        else:
            found = _Found(cls, target, tuple(effect.text for effect in result.effects), text, result)
    for command in meta:
        if not _READ_META.match(command.strip()) or "\\\\" in command or "\n" in command.strip():
            found = _worse(found, _Found("unseen", target, (f"runs the psql command {command.strip()[:60]}",)))
    if hidden_input or output or stdin_is_input:
        found = _worse(found, _Found("unseen", target, ("reads SQL from a file or writes output that AI Guardian can't see",)))
    if unsafe and found.cls == "read":
        found = _Found("unseen", target, ("runs psql with options AI Guardian doesn't check",), found.sql, found.sql_result)
    return found


def _worse(current: _Found, other: _Found) -> _Found:
    if SHELL_RANK[other.cls] > SHELL_RANK[current.cls]:
        return _Found(other.cls, other.target, current.effects + other.effects, current.sql, current.sql_result)
    return _Found(current.cls, current.target, current.effects + other.effects, current.sql, current.sql_result)


# (program, words that must start the command, flag or None, class, effect)
_COMMANDS: tuple[tuple[str, tuple[str, ...], str | None, ShellCls, str], ...] = (
    ("prisma", ("migrate", "reset"), None, "destructive", "drops the database and re-applies every migration; all data is lost"),
    ("prisma", ("db", "push"), "--force-reset", "destructive", "drops the database and recreates it from the schema; all data is lost"),
    ("prisma", ("db", "push"), "--accept-data-loss", "destructive", "applies schema changes even when they delete data (dropped tables or columns)"),
    ("prisma", ("db", "push"), None, "write", "changes the database schema to match schema.prisma"),
    ("prisma", ("migrate", "deploy"), None, "write", "applies pending migrations"),
    ("prisma", ("migrate", "dev"), None, "write", "creates and applies migrations"),
    ("prisma", ("migrate", "resolve"), None, "write", "marks migrations as applied or rolled back"),
    ("prisma", ("db", "seed"), None, "write", "adds seed data"),
    ("prisma", ("db", "execute"), None, "unseen", "runs SQL from a file or input that AI Guardian can't see"),
    ("drizzle-kit", ("push",), "--force", "destructive", "applies schema changes without asking, even ones that delete data"),
    ("drizzle-kit", ("push",), None, "write", "changes the database schema to match your Drizzle schema"),
    ("drizzle-kit", ("drop",), None, "destructive", "deletes migration files"),
    ("drizzle-kit", ("migrate",), None, "write", "applies pending migrations"),
    ("supabase", ("db", "reset"), None, "destructive", "recreates the database from migrations; all data is lost"),
    ("supabase", ("db", "push"), None, "write", "applies local migrations to the linked project"),
    ("supabase", ("migration", "up"), None, "write", "applies pending migrations"),
    ("dropdb", (), None, "destructive", "deletes database {name} and all its data"),
    ("createdb", (), None, "write", "creates database {name}"),
    ("pg_restore", (), "--clean", "destructive", "deletes existing database objects, then restores them from the backup"),
    ("pg_restore", (), None, "write", "restores a backup into the database"),
    ("typeorm", ("schema:drop",), None, "destructive", "deletes every table in the database"),
    ("typeorm", ("schema:sync",), None, "write", "changes the schema to match your entities (it can drop columns)"),
    ("typeorm", ("migration:run",), None, "write", "applies pending migrations"),
    ("typeorm", ("migration:revert",), None, "write", "reverts the last migration"),
    ("sequelize", ("db:drop",), None, "destructive", "deletes the database and all its data"),
    ("sequelize", ("db:migrate:undo:all",), None, "destructive", "reverts every migration, which usually drops every table"),
    ("sequelize", ("db:migrate:undo",), None, "write", "reverts the last migration"),
    ("sequelize", ("db:migrate",), None, "write", "applies pending migrations"),
    ("sequelize", ("db:seed:undo:all",), None, "write", "deletes seed data"),
    ("sequelize", ("db:seed:all",), None, "write", "adds seed data"),
    ("knex", ("migrate:rollback",), "--all", "destructive", "reverts every migration, which usually drops every table"),
    ("knex", ("migrate:latest",), None, "write", "applies pending migrations"),
    ("knex", ("migrate:up",), None, "write", "applies the next migration"),
    ("knex", ("migrate:rollback",), None, "write", "reverts the last batch of migrations"),
    ("knex", ("migrate:down",), None, "write", "reverts the last migration"),
    ("knex", ("seed:run",), None, "write", "adds seed data"),
    ("manage.py", ("flush",), None, "destructive", "deletes every row in every table"),
    ("manage.py", ("reset_db",), None, "destructive", "drops and recreates the database; all data is lost"),
    ("manage.py", ("migrate",), None, "write", "applies migrations"),
    ("manage.py", ("loaddata",), None, "write", "loads fixture data"),
    ("manage.py", ("dbshell",), None, "unseen", "opens a database shell whose input AI Guardian can't see"),
    ("alembic", ("downgrade", "base"), None, "destructive", "reverts every migration, which usually drops every table"),
    ("alembic", ("downgrade",), None, "write", "reverts migrations"),
    ("alembic", ("upgrade",), None, "write", "applies migrations"),
    ("alembic", ("stamp",), None, "write", "marks the database as being at a given revision"),
)
_RAILS_TASKS: dict[str, tuple[ShellCls, str]] = {
    "db:drop": ("destructive", "deletes the database and all its data"),
    "db:reset": ("destructive", "drops and recreates the database; all data is lost"),
    "db:schema:load": ("destructive", "recreates every table from the schema file; existing data is lost"),
    "db:migrate:reset": ("destructive", "drops the database and re-runs every migration; all data is lost"),
    "db:truncate_all": ("destructive", "deletes every row in every table"),
    "db:purge": ("destructive", "deletes all data in the database"),
    "db:migrate": ("write", "applies pending migrations"),
    "db:migrate:redo": ("write", "reverts and re-applies the last migration"),
    "db:rollback": ("write", "reverts the last migration"),
    "db:seed": ("write", "adds seed data"),
    "db:setup": ("write", "creates the database and loads the schema and seeds"),
    "db:prepare": ("write", "creates or migrates the database"),
    "db:create": ("write", "creates the database"),
}


def _tool(
    program: str, args: list[str], assigns: Mapping[str, str], env: Mapping[str, str], container: str | None
) -> _Found | None:
    words = [word for word in args if not word.startswith("-")]
    flags = [word for word in args if word.startswith("-")]
    target = _tool_target(program, args, assigns, env, container)
    if program in ("rails", "rake"):
        found = [
            _Found(_RAILS_TASKS[task][0], target, (_RAILS_TASKS[task][1],))
            for task in words
            if task in _RAILS_TASKS
        ]
        return max(found, key=lambda item: SHELL_RANK[item.cls]) if found else None
    for name, prefix, flag, cls, effect in _COMMANDS:
        if name != program or tuple(words[: len(prefix)]) != prefix:
            continue
        if flag is not None and not _has_flag(flags, flag):
            continue
        rest = words[len(prefix) :]
        return _Found(cls, target, (effect.format(name=rest[-1] if rest else "").replace("  ", " "),))
    return None


def _has_flag(flags: list[str], flag: str) -> bool:
    if any(word == flag or word.startswith(flag + "=") for word in flags):
        return True
    if flag == "--clean":  # pg_restore -c, also inside a group such as -cO
        return any(re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", word) for word in flags)
    return False


# ---------------------------------------------------------------------------
# Targets


def _tool_target(
    program: str, args: list[str], assigns: Mapping[str, str], env: Mapping[str, str], container: str | None
) -> Target:
    if program in ("dropdb", "createdb", "pg_restore"):
        hosts = _option_values(args, ("-h", "--host"))
        connections = _option_values(args, ("-d", "--dbname"))
        return _pg_target(hosts, connections, assigns, env, container)
    if program == "supabase":
        urls = _option_values(args, ("--db-url",))
        if urls:
            return _target_from_connection(urls[0], assigns, env) or UNKNOWN_TARGET
        if "--linked" in args:
            return Target("unknown", "", "the linked Supabase project")
        return Target("host", "localhost", "the local Supabase database")
    url = assigns.get("DATABASE_URL") or env.get("DATABASE_URL")
    if url:
        target = _target_from_connection(url, assigns, env)
        if target is not None:
            return target
    if container:
        return _container_target(container)
    return Target("unknown", "", "the database your project is configured to use")


def _option_values(args: list[str], names: tuple[str, ...]) -> list[str]:
    values: list[str] = []
    for index, word in enumerate(args):
        for name in names:
            if word == name and index + 1 < len(args):
                values.append(args[index + 1])
            elif word.startswith(name + "="):
                values.append(word.split("=", 1)[1])
            elif not name.startswith("--") and word.startswith(name) and len(word) > len(name):
                values.append(word[len(name) :])
    return values


def _pg_target(
    hosts: list[str],
    connections: list[str],
    assigns: Mapping[str, str],
    env: Mapping[str, str],
    container: str | None,
) -> Target:
    for host in hosts:
        resolved = _resolve(host, assigns, env)
        return host_target(resolved) if resolved else Target("unknown", "", f"the database at {host}")
    for connection in connections:
        target = _target_from_connection(connection, assigns, env)
        if target is not None:
            return target
    if container:
        return _container_target(container)
    host = assigns.get("PGHOST") or env.get("PGHOST")
    if host:
        return host_target(host)
    return Target("host", "localhost", "the local database")


def _container_target(container: str) -> Target:
    return Target("host", f"docker:{container}", f"the database in container {container}")


def _resolve(value: str, assigns: Mapping[str, str], env: Mapping[str, str]) -> str | None:
    """A literal value, or a $VARIABLE looked up in the command and environment."""
    match = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", value.strip())
    if not match:
        return None if "$" in value else value
    return assigns.get(match.group(1)) or env.get(match.group(1))


def _target_from_connection(value: str, assigns: Mapping[str, str], env: Mapping[str, str]) -> Target | None:
    """The host in a postgres:// URL or a "host=..." connection string; None for a plain name."""
    resolved = _resolve(value, assigns, env)
    if resolved is None:
        return Target("unknown", "", f"the database in {value}")
    if resolved.lower().startswith(("postgres://", "postgresql://")):
        try:
            host = urlsplit(resolved).hostname
        except ValueError:
            host = None
        return host_target(host) if host else Target("host", "localhost", "the local database")
    match = re.search(r"(?:^|\s)host\s*=\s*'?([^\s']+)", resolved)
    if match:
        return host_target(match.group(1))
    return None


# ---------------------------------------------------------------------------
# AI Guardian's own folder


def _home_markers(home: Path) -> tuple[str, ...]:
    markers = {".ai-guardian", "AI_GUARDIAN_HOME", str(home)}
    try:
        markers.add("~/" + str(home.relative_to(Path.home())))
    except ValueError:
        pass
    return tuple(marker for marker in markers if marker and marker not in ("/", "~/."))


def _mentions(text: str, markers: tuple[str, ...]) -> bool:
    return any(marker in text for marker in markers)
