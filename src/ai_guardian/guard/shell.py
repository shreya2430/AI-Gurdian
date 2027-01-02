"""Recognise database commands in Bash (spec 4.2 item 3, ADR-0004), and
commands that would loosen AI Guardian itself (ADR-0009).

A command is split into simple commands. Wrappers (sudo, env, npx, docker
exec, ssh, bash -c, ...) are peeled off, and the program decides what each
part does:

- psql -c: the SQL is classified; a read needs every flag on a safe list
- ORM and CLI commands (prisma migrate reset, rails db:drop, ...): a table
- SQL we can't see (psql -f, a pipe into psql, heredocs fed to a shell,
  eval, $(...)): "unseen"
- a short list of harmless commands (cd, echo, grep, head, ...): nothing
- anything else is unread. AI Guardian can't vouch for it, so the command
  as a whole is never allowed (ADR-0004)

Each part names its own database, and a database counts only when the
command itself names it (ADR-0005). Bare psql, $VARIABLES, service files,
ssh, and anything after export or source are an unknown database.
"""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Literal, Mapping
from urllib.parse import parse_qs, urlsplit

from .config import Config, guardian_home
from .actions import OTHER_REPO, ActionInfo, classify_action
from .sql import SqlResult, classify_sql
from .targets import UNKNOWN_TARGET, Target, host_target, supabase_target

ShellCls = Literal["read", "write", "destructive", "unknown", "unseen", "self"]
SHELL_RANK = {"read": 0, "write": 1, "unseen": 2, "unknown": 3, "self": 4, "destructive": 5}


@dataclass(frozen=True)
class ShellPart:
    """One thing a command does to a database (or to AI Guardian)."""

    cls: ShellCls
    target: Target
    effects: tuple[str, ...] = ()
    sql: str | None = None
    sql_result: SqlResult | None = None
    action: ActionInfo | None = None


@dataclass(frozen=True)
class ShellCall:
    cls: ShellCls  # the worst part's class
    target: Target  # and its database
    effects: tuple[str, ...]
    sql: str | None
    sql_result: SqlResult | None
    parts: tuple[ShellPart, ...] = ()
    unread: bool = False  # some of the command is neither a database command nor a harmless one


# Every program name matched below.
RECOGNISED_TOOLS: frozenset[str] = frozenset(
    {
        "psql", "prisma", "drizzle-kit", "supabase", "dropdb", "createdb", "pg_restore",
        "typeorm", "sequelize", "knex", "rails", "rake", "manage.py", "alembic", "guardian",
    }
)
_DB_TOOLS = RECOGNISED_TOOLS - {"guardian"}
# Other names people type for them.
_ALIASES = {
    "sequelize-cli": "sequelize", "ai-guardian": "guardian", "django-admin": "manage.py",
    "claude-code": "claude",
}
# hooks/guard sends a Bash command to Python only when it contains one of
# these (case ignored). They must cover every program, alias and module
# recognised here; tests/test_guard_shell.py checks this list against
# hooks/guard.
QUICK_KEYWORDS: tuple[str, ...] = (
    "psql", "prisma", "drizzle", "supabase", "dropdb", "createdb", "pg_restore", "typeorm",
    "sequelize", "knex", "rails", "rake", "manage.py", "django", "alembic", "guardian",
    "ai-guardian", ".ai-guardian", "enabledPlugins", "disableAllHooks", "settings.json",
    "settings.local.json",
)

_TOOL_WORD = re.compile(
    r"(?<![\w.-])(?:psql|prisma|drizzle-kit|supabase|dropdb|createdb|pg_restore|typeorm[\w-]*"
    r"|sequelize(?:-cli)?|knex|rails|rake|manage\.py|django-admin|alembic)(?![\w-])",
    re.I,
)
# Shapes whose real command text we can't read.
_HIDDEN = re.compile(
    r"\$\(|`|(?<![\w-])eval(?![\w-])"
    r"|(?<![\w-])(?:ba|z|da|k|mk|a|fi)?sh\s+(?:[-+]\S*\s+(?:(?![-+])\S+\s+)?)*-[A-Za-z]*c(?![\w-])"
    r"|(?<![\w-])su\s+.*\s-c(?![\w-])"
    r"|(?<![\w-])(?:python[\d.]*|node|perl|ruby|php|deno|bun)\s+(?:-[A-Za-z]+\s+)*-(?:c|e|-eval)(?![\w-])",
    re.I,
)
_PROCESS_SUBSTITUTION = re.compile(r"[<>]\(")
_SELF_TEXT = re.compile(
    r"(?<![\w-])(?:guardian|ai_guardian\.cli)\s+(?:dev|strict|config)(?![\w-])"
    r"|(?<![\w-])plugins?\s+(?:marketplace\s+)?(?:uninstall|disable|remove|rm)\b[^\n]*ai-guardian",
    re.I,
)
# Claude Code's settings files (in .claude, or in a CLAUDE_CONFIG_DIR such as
# ~/.claude-work), and the settings in them that turn AI Guardian or every
# hook off.
CLAUDE_SETTINGS = re.compile(
    r"claude[^\s'\"/\\]*[/\\]settings(?:\.local)?\.json|managed-settings\.json", re.I
)
_SETTINGS_FILE = re.compile(r"settings(?:\.local)?\.json", re.I)
LOOSENING = re.compile(r"enabledPlugins|disableAllHooks|ai-guardian", re.I)
SETTINGS_EFFECT = "changes Claude Code settings that can turn AI Guardian off"
_MAY_CHANGE_SETTINGS = "may change Claude Code settings that can turn AI Guardian off"
_HEREDOC = re.compile(r"<<(?!<)(-?)\s*(?:'([^'\n]*)'|\"([^\"\n]*)\"|\\?([A-Za-z_][\w-]*))")
_SHELLISH = re.compile(
    r"(?<![\w-])(?:ba|z|da|k|fi)?sh(?![\w-])|psql|python|node|ruby|perl|ssh|exec|rails|rake", re.I
)
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PUNCTUATION = ";&|()<>\n"
_KEYWORDS = {"{", "}", "!", "if", "then", "else", "elif", "do", "while", "until", "time"}
# Programs that only read: mentioning AI Guardian's folder isn't changing it.
_SAFE_READERS = {
    "cat", "less", "more", "head", "tail", "ls", "grep", "rg", "wc", "stat", "file", "jq",
    "tree", "bat", "du", "diff", "cmp", "shasum", "sha256sum", "md5", "md5sum", "realpath",
}
# Commands that can't change anything, so they don't stop an allow. Anything
# that runs other commands or writes files (tee, sed, awk, find, xargs,
# rg --pre, sort -o, file -C, ...) is deliberately missing.
_HARMLESS = frozenset(
    {
        "cat", "head", "tail", "wc", "ls", "grep", "egrep", "fgrep", "cut", "tr", "nl", "column",
        "jq", "diff", "cmp", "stat", "du", "shasum", "sha256sum", "md5", "md5sum", "realpath",
        "basename", "dirname", "echo", "printf", "true", "false", ":", "pwd", "cd", "sleep",
        "read", "test", "[", "[[", "for", "case", "esac", "fi", "done", "}", "function",
        "export", "unset", "declare", "typeset", "local", "readonly", "set",
    }
)
_RUNNERS = {
    "xargs", "parallel", "ssh", "watch", "find", "flock", "su", "script", "entr", "nodemon",
    "docker", "podman", "kubectl", "oc", "env-cmd", "dotenv", "dotenvx", "doppler", "op",
    "infisical", "npm", "pnpm", "yarn", "bun", "npx", "bunx", "uv", "poetry", "pipenv",
}
_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "fish"}
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}
_MAX_DEPTH = 3  # bash -c inside ssh inside bash -c: deeper than that isn't read


@dataclass
class _Segment:
    words: list[str] = field(default_factory=list)
    redirects: list[tuple[str, str]] = field(default_factory=list)
    piped_in: bool = False


@dataclass(frozen=True)
class _Context:
    markers: tuple[str, ...]
    env: Mapping[str, str]
    env_changed: bool = False  # the command changes connection settings (export, source, ...)
    remote: str | None = None  # inside ssh <host>: every database there is unknown
    depth: int = 0
    cfg: Config = field(default_factory=Config)
    cwd: str | None = None


def inspect_command(
    command: str, home: Path | None = None, env: Mapping[str, str] | None = None,
    cfg: Config | None = None, cwd: str | None = None,
) -> ShellCall | None:
    """What a Bash command does to a database, or None when it does nothing AI Guardian decides."""
    if not isinstance(command, str) or not command.strip():
        return None
    home = home or guardian_home()
    env = os.environ if env is None else env
    parts, unread = _inspect(command, _Context(_home_markers(home), env, cfg=cfg or Config(), cwd=cwd))
    if not parts:
        return None
    return _combine(parts, unread)


def _inspect(command: str, ctx: _Context) -> tuple[list[ShellPart], bool]:
    """The parts of a command, and whether any of it is unread."""
    text, code_heredocs = _strip_heredocs(command.replace("\\\n", ""))
    text = _plain_quotes(text)
    parts: list[ShellPart] = []
    hidden = bool(_HIDDEN.search(text)) or bool(code_heredocs)
    unread = hidden or bool(_PROCESS_SUBSTITUTION.search(text))
    hidden_text = text + "\n" + "\n".join(code_heredocs)
    if hidden:
        if _SELF_TEXT.search(hidden_text) or _mentions(hidden_text, ctx.markers):
            parts.append(ShellPart("self", UNKNOWN_TARGET, ("changes AI Guardian's own settings or files",)))
        elif _TOOL_WORD.search(hidden_text):
            parts.append(ShellPart("unseen", UNKNOWN_TARGET, ("runs database commands AI Guardian can't see in full",)))
    if CLAUDE_SETTINGS.search(hidden_text) and LOOSENING.search(hidden_text):
        parts.append(ShellPart("self", UNKNOWN_TARGET, (SETTINGS_EFFECT,)))

    segments = _segments(text)
    if segments is None:  # e.g. an unclosed quote
        if _SELF_TEXT.search(text) or _mentions(text, ctx.markers):
            parts.append(ShellPart("self", UNKNOWN_TARGET, ("changes AI Guardian's own settings or files",)))
        elif _TOOL_WORD.search(text):
            parts.append(ShellPart("unseen", UNKNOWN_TARGET, ("runs a command AI Guardian can't read",)))
        return _settings_part(parts, hidden_text, unread=True), True
    if not ctx.env_changed and _changes_connection_settings(segments):
        ctx = replace(ctx, env_changed=True)
    for segment in segments:
        found, segment_unread = _classify_segment(segment, ctx)
        parts.extend(found)
        unread = unread or segment_unread
    return _settings_part(parts, hidden_text, unread), unread


def _settings_part(parts: list[ShellPart], text: str, unread: bool) -> list[ShellPart]:
    """Add a self part when a command that can write mentions a Claude Code
    settings file: copying over, emptying or removing one can drop AI Guardian's
    entry without naming it. Commands that only read (cat, jq, grep) stay quiet."""
    if not unread or any(part.cls == "self" for part in parts):
        return parts
    if CLAUDE_SETTINGS.search(text) or (_SETTINGS_FILE.search(text) and LOOSENING.search(text)):
        parts.append(ShellPart("self", UNKNOWN_TARGET, (_MAY_CHANGE_SETTINGS,)))
    return parts


# Bash's $'…' (ANSI-C) escapes, decoded the way bash decodes them.
_ANSI_C = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
    "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?",
}
_ANSI_C_NUMBER = {"0": (r"[0-7]{1,3}", 8, 0), "x": (r"[0-9A-Fa-f]{1,2}", 16, 1), "u": (r"[0-9A-Fa-f]{1,4}", 16, 1),
                  "U": (r"[0-9A-Fa-f]{1,8}", 16, 1)}


def _plain_quotes(text: str) -> str:
    """Rewrite $'…' and $"…" as plain quotes holding the text the program gets.

    The lexer only knows POSIX quoting, so it would read $'DROP TABLE users' as
    "$DROP TABLE users", which looks like shell-built SQL instead of a DROP.
    Quotes inside other quotes, an escaped $, and an unterminated $'…' are left
    alone. Inside double quotes, bash drops the backslash of \\$ and \\` and the
    lexer doesn't, so that is done here too: bash -c "psql -c \\$'…'" then
    reaches the inner command as $'…'."""
    if not any(mark in text for mark in ("$'", '$"', "\\$", "\\`")):
        return text
    out: list[str] = []
    quote: str | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote == "'":
            quote = None if char == "'" else quote
        elif quote == '"':
            if char == "\\" and index + 1 < len(text):
                following = text[index + 1]
                out.append(following if following in "$`" else text[index : index + 2])
                index += 2
                continue
            quote = None if char == '"' else quote
        elif char == "\\" and index + 1 < len(text):
            out.append(text[index : index + 2])
            index += 2
            continue
        elif char == "$" and text[index + 1 : index + 2] == "'":
            decoded = _decode_ansi_c(text, index + 2)
            if decoded is None:  # unterminated: let the lexer reject it
                out.append(text[index:])
                break
            value, index = decoded
            out.append("'" + value.replace("'", "'\\''") + "'")
            continue
        elif char == "$" and text[index + 1 : index + 2] == '"':
            index += 1  # $"…" is "…" outside a translated locale
            continue
        elif char in "'\"":
            quote = char
        out.append(char)
        index += 1
    return "".join(out)


def _decode_ansi_c(text: str, index: int) -> tuple[str, int] | None:
    """The text of a $'…' string starting at index, and the index after its end."""
    out: list[str] = []
    while index < len(text):
        char = text[index]
        if char == "'":
            return "".join(out), index + 1
        if char != "\\" or index + 1 >= len(text):
            out.append(char)
            index += 1
            continue
        code = text[index + 1]
        if code in _ANSI_C:
            out.append(_ANSI_C[code])
            index += 2
            continue
        number = _ANSI_C_NUMBER.get("0" if code in "01234567" else code)
        if number is not None:
            pattern, base, skip = number
            match = re.match(pattern, text[index + 1 + skip :])
            if match:
                value = int(match.group(), base)
                out.append(chr(value) if value <= 0x10FFFF else "\ufffd")
                index += 1 + skip + len(match.group())
                continue
        if code == "c" and index + 2 < len(text):
            out.append(chr(ord(text[index + 2]) & 0x1F))
            index += 3
            continue
        out.append(char + code)  # bash keeps an unknown escape as it is
        index += 2
    return None


def _combine(parts: list[ShellPart], unread: bool) -> ShellCall:
    worst = max(parts, key=lambda part: SHELL_RANK[part.cls])
    effects: dict[str, None] = {}
    for part in sorted(parts, key=lambda part: -SHELL_RANK[part.cls]):
        effects.update(dict.fromkeys(part.effects))
    with_sql = [part for part in parts if part.sql is not None]
    sql_part = max(with_sql, key=lambda part: SHELL_RANK[part.cls]) if with_sql else None
    return ShellCall(
        worst.cls,
        worst.target,
        tuple(effects),
        sql_part.sql if sql_part else None,
        sql_part.sql_result if sql_part else None,
        tuple(parts),
        unread,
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


def _writes(operator: str, target: str) -> bool:
    """Whether a redirect writes a file (2>&1 and >/dev/null don't)."""
    if ">" not in operator:
        return False
    if target == "/dev/null" or target == "-":
        return False
    return not (operator.endswith("&") and target.isdigit())


_ENV_BUILTINS = {"export", "unset", "declare", "typeset", "local", "readonly"}


def _changes_connection_settings(segments: list[_Segment]) -> bool:
    """Whether the command changes the environment psql and other tools read
    their connection settings from (export PGHOST=..., source .env, set -a)."""
    for segment in segments:
        words = list(segment.words)
        while words and words[0] in _KEYWORDS:
            words.pop(0)
        if not words:
            continue
        program = words[0]
        if program in ("source", ".", "eval"):
            return True
        if program == "set" and any(
            word == "allexport" or (word.startswith("-") and not word.startswith("--") and "a" in word[1:])
            for word in words[1:]
        ):
            return True
        if program in _ENV_BUILTINS and any(_connection_name(word) or "$" in word for word in words[1:]):
            return True
        if all(_ASSIGNMENT.match(word) for word in words) and any(_connection_name(word) for word in words):
            return True  # PGHOST=prod on its own changes an exported variable
    return False


def _connection_name(word: str) -> bool:
    name = word.split("=", 1)[0].upper()
    return name.startswith("PG") or "DATABASE" in name


# ---------------------------------------------------------------------------
# One simple command


@dataclass
class _Unwrapped:
    words: list[str]
    assigns: dict[str, str]
    container: str | None = None
    unknown_env: bool = False  # connection settings come from somewhere AI Guardian can't read
    nested: str | None = None  # a command given as text: bash -c '...', ssh host '...'
    remote: str | None = None  # ssh's host
    via: str = ""
    wrapped: bool = False


@dataclass(frozen=True)
class _Where:
    """What decides a part's database: the command's own settings, and what the context hides."""

    assigns: Mapping[str, str]
    container: str | None
    unknown_env: bool
    ctx: _Context


def _classify_segment(segment: _Segment, ctx: _Context) -> tuple[list[ShellPart], bool]:
    """The parts one simple command adds, and whether any of it is unread."""
    words = list(segment.words)
    assigns: dict[str, str] = {}
    while words and (words[0] in _KEYWORDS or _ASSIGNMENT.match(words[0])):
        word = words.pop(0)
        if _ASSIGNMENT.match(word):
            key, value = word.split("=", 1)
            assigns[key] = value

    parts: list[ShellPart] = []
    writes_file = False
    for operator, target in segment.redirects:
        if _writes(operator, target):
            writes_file = True
            if _mentions(target, ctx.markers):
                parts.append(ShellPart("self", UNKNOWN_TARGET, ("changes files in AI Guardian's folder",)))
    reads_input = any(operator == "<" for operator, _ in segment.redirects)

    unwrapped = _unwrap(words, assigns)
    if unwrapped.nested is not None:
        parts.extend(_nested(unwrapped, ctx))
        return parts, True
    words = unwrapped.words
    if not words:
        return parts, writes_file or unwrapped.wrapped

    program = _program(words[0])
    args = words[1:]
    where = _Where(unwrapped.assigns, unwrapped.container, unwrapped.unknown_env, ctx)
    result: ShellPart | None = None
    if program == "guardian":
        result = _guardian(args)
    elif program == "claude":
        result = _claude(args)
    elif program == "psql":
        result = _psql(args, where, segment.piped_in or reads_input)
    elif program in _DB_TOOLS:
        result = _tool(program, args, where)
    elif program in _RUNNERS and any(_runs_db_tool(word) for word in args):
        result = ShellPart("unseen", UNKNOWN_TARGET, (f"runs a database command through {program}",))
    else:
        result = classify_action(words, ctx.cwd, ctx.cfg)
        if (result is not None and result.action is not None and result.action.kind == "git"
                and any(key in where.assigns for key in ("GIT_DIR", "GIT_WORK_TREE"))):
            result = replace(result, action=replace(result.action, no_backup=OTHER_REPO))
        if result is not None and any(_mentions(word, ctx.markers) for word in args):
            result = ShellPart("self", UNKNOWN_TARGET, ("changes files in AI Guardian's folder",))

    if result is None and program not in _SAFE_READERS and program != "guardian":
        if any(_mentions(word, ctx.markers) for word in args):
            result = ShellPart("self", UNKNOWN_TARGET, ("changes files in AI Guardian's folder",))
    if result is not None:
        parts.append(result)
    # A delete AI Guardian keeps quiet about (one file, a scratch folder) still
    # isn't harmless: it leaves the decision to Claude Code, never to an allow.
    unread = writes_file or (result is None and program not in _HARMLESS)
    return parts, unread


def _nested(unwrapped: _Unwrapped, ctx: _Context) -> list[ShellPart]:
    """The parts of a command given as text (bash -c '...', ssh host '...')."""
    text = unwrapped.nested or ""
    if ctx.depth >= _MAX_DEPTH:
        if _TOOL_WORD.search(text):
            return [ShellPart("unseen", UNKNOWN_TARGET, (f"runs database commands through {unwrapped.via}",))]
        return []
    inner = replace(ctx, depth=ctx.depth + 1, remote=unwrapped.remote or ctx.remote)
    parts, _ = _inspect(text, inner)
    return parts


def _runs_db_tool(word: str) -> bool:
    if _program(word) in _DB_TOOLS:
        return True
    return any(char.isspace() for char in word) and bool(_TOOL_WORD.search(word))


def _program(word: str) -> str:
    name = word.rsplit("/", 1)[-1]
    if "@" in name[1:]:
        name = name[: name.index("@", 1)]  # npx prisma@5
    name = name.lower()
    if name.startswith("typeorm"):
        return "typeorm"
    return _ALIASES.get(name, name)


def _skip_options(words: list[str], with_value: set[str]) -> list[str]:
    """Skip leading options; with_value names the ones that take the next
    word. A group of short flags (-iu postgres) takes a value when its last
    letter does."""
    index = 0
    while index < len(words):
        word = words[index]
        if word == "--":
            return words[index + 1 :]
        if not word.startswith("-") or word == "-":
            break
        takes_value = word in with_value or (
            not word.startswith("--") and len(word) > 2 and "-" + word[-1] in with_value
        )
        index += 2 if takes_value else 1
    return words[index:]


_DOCKER_VALUES = {
    "-e", "--env", "--env-file", "-u", "--user", "-w", "--workdir", "--detach-keys", "--index",
    "--name", "--network", "--net", "-v", "--volume", "-p", "--publish", "--entrypoint",
    "--platform", "-l", "--label", "--mount", "-h", "--hostname", "--add-host",
}
_SU_VALUES = {
    "-s", "--shell", "-g", "--group", "-G", "--supp-group", "-w", "--whitelist-environment",
}
_SSH_VALUES = set("BbcDEeFIiJLlmOoPpQRSWw")


def _unwrap(words: list[str], assigns: dict[str, str]) -> _Unwrapped:
    """Peel wrappers off the command."""
    out = _Unwrapped(list(words), assigns)
    for _ in range(12):  # wrappers can nest; never loop forever
        if not out.words:
            break
        program = _program(out.words[0])
        rest = out.words[1:]
        if program in ("sudo", "doas"):
            rest = _skip_options(
                rest,
                {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "--user", "--group", "--chdir",
                 "--prompt", "--role", "--type", "--host", "--other-user", "--close-from"},
            )
        elif program == "env":
            while rest and (rest[0].startswith("-") or _ASSIGNMENT.match(rest[0])):
                if _ASSIGNMENT.match(rest[0]):
                    key, value = rest[0].split("=", 1)
                    out.assigns[key] = value
                    rest = rest[1:]
                elif rest[0] in ("-u", "--unset", "-C", "--chdir", "-S", "--split-string"):
                    rest = rest[2:]
                else:
                    rest = rest[1:]
        elif program in ("time", "nohup", "exec", "command", "builtin", "nice", "ionice", "stdbuf", "caffeinate", "chronic", "unbuffer"):
            rest = _skip_options(rest, {"-n", "-c", "-p", "-i", "-o", "-e", "-a"})
        elif program == "setsid":
            rest = _skip_options(rest, set())
        elif program == "taskset":
            rest = _skip_options(rest, set())[1:]  # the CPU mask or list
        elif program in ("gosu", "su-exec"):
            rest = rest[1:]  # the user
        elif program in ("su", "runuser"):
            command, rest = _su_command(rest)
            if command is not None:
                out.nested, out.via, out.words, out.wrapped = command, f"{program} -c", [], True
                break
        elif program == "timeout":
            rest = _skip_options(rest, {"-s", "--signal", "-k", "--kill-after"})[1:]
        elif program in ("npx", "bunx"):
            rest = _skip_options(rest, {"-p", "--package"})
        elif program in ("pnpm", "yarn", "bun"):
            if rest and rest[0] in ("dlx", "exec", "x"):
                rest = _skip_options(rest[1:], {"-p", "--package"})
            elif not (rest and _program(rest[0]) in RECOGNISED_TOOLS):
                break
        elif program == "npm":
            if not (rest and rest[0] in ("exec", "x")):
                break
            rest = rest[1:]
            rest = rest[rest.index("--") + 1 :] if "--" in rest else _skip_options(rest, {"-p", "--package"})
        elif program in ("docker", "podman", "docker-compose"):
            if not _docker(out, program, rest):
                break
            out.wrapped = True
            continue
        elif program in ("kubectl", "oc"):
            if "exec" not in rest or "--" not in rest:
                break
            before = rest[: rest.index("--")]
            pods = [word for word in before[before.index("exec") + 1 :] if not word.startswith("-")]
            out.container = pods[0] if pods else out.container
            out.assigns = {}
            rest = rest[rest.index("--") + 1 :]
        elif program == "bundle" and rest[:1] == ["exec"]:
            rest = rest[1:]
        elif program in ("uv", "poetry", "pipenv", "pdm", "hatch") and rest[:1] == ["run"]:
            rest = _skip_options(rest[1:], {"--with", "--python", "-p", "--extra", "--group", "--env-file", "--package"})
        elif program in ("dotenv", "dotenvx", "doppler", "op", "infisical", "env-cmd") and "--" in rest:
            out.unknown_env = True  # settings come from a file or a secrets manager
            rest = rest[rest.index("--") + 1 :]
        elif re.fullmatch(r"python[\d.]*", program):
            rest = _skip_options(rest, {"-X", "-W"}) if rest[:1] != ["-m"] else rest
            if rest[:1] == ["-m"] and len(rest) > 1:
                module = rest[1].lower()
                mapped = {"ai_guardian.cli": "guardian", "ai_guardian": "guardian", "alembic": "alembic", "django": "manage.py"}
                if module not in mapped:
                    break
                rest = [mapped[module], *rest[2:]]
            elif not (rest and _program(rest[0]) == "manage.py"):
                break
        elif program in _SHELLS:
            command = _shell_command(rest)
            if command is None:
                break
            out.nested, out.via, out.words, out.wrapped = command, f"{program} -c", [], True
            break
        elif program == "ssh":
            host, remote = _ssh_command(rest)
            if host is None or not remote.strip():
                break
            out.nested, out.remote, out.via, out.words, out.wrapped = remote, host, f"ssh {host}", [], True
            break
        else:
            break
        out.words = rest
        out.wrapped = True
    return out


def _docker(out: _Unwrapped, program: str, rest: list[str]) -> bool:
    """docker exec / run: the container, and the settings passed into it with -e."""
    if program == "docker-compose":
        rest = ["compose", *rest]
    if rest[:1] in (["exec"], ["run"]):
        rest = rest[1:]
    elif rest[:2] in (["compose", "exec"], ["compose", "run"], ["container", "exec"], ["container", "run"]):
        rest = rest[2:]
    else:
        return False
    inner: dict[str, str] = {}
    index = 0
    while index < len(rest):
        word = rest[index]
        if word == "--":
            index += 1
            break
        if not word.startswith("-") or word == "-":
            break
        name, value = word, None
        if word.startswith("--") and "=" in word:
            name, value = word.split("=", 1)
        elif not word.startswith("--") and len(word) > 2:
            letters = word[1:]
            first = next((at for at, letter in enumerate(letters) if "-" + letter in _DOCKER_VALUES), None)
            if first is not None:
                name, value = "-" + letters[first], letters[first + 1 :] or None
        if name not in _DOCKER_VALUES:
            index += 1
            continue
        if value is None:
            value = rest[index + 1] if index + 1 < len(rest) else ""
            index += 2
        else:
            index += 1
        if name in ("-e", "--env"):
            if "=" in value:
                key, setting = value.split("=", 1)
                inner[key] = setting
            elif _connection_name(value):
                out.unknown_env = True  # passes the outer shell's value through
        elif name == "--env-file":
            out.unknown_env = True
    rest = rest[index:]
    out.assigns = inner  # the outer shell's prefix assignments don't reach the container
    if not rest:
        out.words = []
        return True
    out.container, out.words = rest[0], rest[1:]
    return True


def _shell_command(rest: list[str]) -> str | None:
    """The command text after bash/sh/zsh options that include -c."""
    index, has_c = 0, False
    while index < len(rest):
        word = rest[index]
        if word == "--":
            index += 1
            break
        if word in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
            index += 2
            continue
        if word.startswith("--"):
            index += 1
            continue
        if len(word) > 1 and word[0] in "-+":
            if word[0] == "-" and "c" in word[1:]:
                has_c = True
            index += 2 if (len(word) > 2 and word[-1] in "oO") else 1  # -euo pipefail
            continue
        break
    if has_c and index < len(rest):
        return rest[index]
    return None


def _su_command(rest: list[str]) -> tuple[str | None, list[str]]:
    """su / runuser: the -c command text, or the command that follows the options."""
    index, user_seen = 0, False
    while index < len(rest):
        word = rest[index]
        if word == "--":
            return None, rest[index + 1 :]
        if word == "-":
            index += 1
            continue
        if word in ("-c", "--command"):
            return (rest[index + 1] if index + 1 < len(rest) else ""), []
        if word.startswith("--command="):
            return word.split("=", 1)[1], []
        if word in ("-u", "--user"):
            user_seen = True
            index += 2
            continue
        if word in _SU_VALUES:
            index += 2
            continue
        if word.startswith("-") and len(word) > 1:
            if not word.startswith("--") and word.endswith("c"):
                return (rest[index + 1] if index + 1 < len(rest) else ""), []
            index += 1
            continue
        if not user_seen:  # su [user]
            user_seen = True
            index += 1
            continue
        break
    return None, rest[index:]


def _ssh_command(rest: list[str]) -> tuple[str | None, str]:
    """ssh's host and the remote command, as ssh sends it (words joined by spaces)."""
    index = 0
    while index < len(rest):
        word = rest[index]
        if word == "--":
            index += 1
            break
        if not word.startswith("-") or word == "-":
            break
        letters = word[1:]
        step = 1
        for position, letter in enumerate(letters):
            if letter in _SSH_VALUES:
                step = 1 if position + 1 < len(letters) else 2  # -p22 or -p 22
                break
        index += step
    if index >= len(rest):
        return None, ""
    return rest[index], " ".join(rest[index + 1 :])


# ---------------------------------------------------------------------------
# Programs


# Settings subcommands that only show the settings: no approval needed.
_GUARDIAN_READ_ONLY = (["dev"], ["dev", "list"], ["strict"], ["strict", "status"], ["tools"],
                       ["undo"], ["undo", "list"], ["undo", "show"])
# Commands that change what Claude Code has installed, how AI Guardian behaves, or your files (undo).
_GUARDIAN_CHANGES = {"dev": "AI Guardian's settings", "strict": "AI Guardian's settings", "config": "AI Guardian's settings",
                     "add": "what Claude Code has installed", "remove": "what Claude Code has installed",
                     "tidy": "what Claude Code has installed", "tools": "which tools Claude Code can use",
                     "undo": "your files or database from a backup"}


def _guardian(args: list[str]) -> ShellPart | None:
    commands = [word for word in args if not word.startswith("-")]
    lowered = [word.lower() for word in commands]
    if lowered in _GUARDIAN_READ_ONLY or lowered[:2] == ["undo", "show"]:
        return None
    if commands and commands[0].lower() in _GUARDIAN_CHANGES:
        shown = " ".join(["guardian", *args])[:120]
        return ShellPart("self", UNKNOWN_TARGET, (f"changes {_GUARDIAN_CHANGES[commands[0].lower()]} ({shown})",))
    return None


def _claude(args: list[str]) -> ShellPart | None:
    lowered = [word.lower() for word in args]
    for index, word in enumerate(lowered):
        if word in ("plugin", "plugins"):  # after any global options (claude --debug plugin ...)
            following = lowered[index + 1 : index + 4]
            if any(verb in ("uninstall", "disable", "remove", "rm") for verb in following) and any(
                "ai-guardian" in later for later in lowered[index:]
            ):
                shown = " ".join(["claude", *args])[:120]
                return ShellPart("self", UNKNOWN_TARGET, (f"turns AI Guardian off ({shown})",))
            break
    return None


# $SQL, ${SQL}, $(cat q.sql) or `cat q.sql` left in psql -c text: the shell fills it in.
_SHELL_EXPANSION = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$\([^)]*\)?|`[^`]*`?")
_PSQL_VALUE_FLAGS = {"-h", "--host", "-p", "--port", "-U", "--username", "-d", "--dbname", "-P", "--pset"}
_PSQL_SAFE_FLAGS = {"-X", "--no-psqlrc", "-A", "--no-align", "-t", "--tuples-only", "-q", "--quiet", "--csv"}
_READ_META = re.compile(r"^\\(?:d[A-Za-z]*\+?|l\+?|conninfo|sf\+?|sv\+?|encoding|echo)(?:\s|$)")
_META_NAME = re.compile(r"^\\(!|[A-Za-z]+)")


def _psql(args: list[str], where: _Where, stdin_is_input: bool) -> ShellPart:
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

    target = _pg_target(hosts, connections, where)
    if missing_value:
        return ShellPart("unseen", target, ("runs psql with arguments AI Guardian can't read",))
    if not sql and not meta:
        return ShellPart("unseen", target, ("runs SQL from a file or input that AI Guardian can't see",))

    names = [_meta_name(command) for command in meta]
    if any(name in ("c", "connect") for name in names):
        target = Target("unknown", "", "another database (the command switches with \\connect)")
    found = _psql_sql(";\n".join(sql), target) if sql else ShellPart("read", target)
    for command, name in zip(meta, names):
        shown = command.strip()[:60]
        if _meta_escapes(command.strip(), name):
            computer = Target("unknown", "", "the computer psql runs on")
            effect = f"the psql command {shown} runs a program or SQL AI Guardian can't see"
            found = _worse(found, ShellPart("unknown", computer, (effect,)))
        elif name in ("c", "connect"):
            found = _worse(found, ShellPart("unseen", target, (f"switches to another database ({shown})",)))
        elif not _READ_META.match(command.strip()) or "\\\\" in command or "\n" in command.strip():
            found = _worse(found, ShellPart("unseen", target, (f"runs the psql command {shown}",)))
    if hidden_input or output or stdin_is_input:
        found = _worse(found, ShellPart("unseen", target, ("reads SQL from a file or writes output that AI Guardian can't see",)))
    if unsafe and found.cls == "read":
        found = ShellPart("unseen", target, ("runs psql with options AI Guardian doesn't check",), found.sql, found.sql_result)
    return found


def _meta_name(command: str) -> str:
    match = _META_NAME.match(command.strip())
    return match.group(1).lower() if match else ""


def _meta_escapes(command: str, name: str) -> bool:
    """psql commands that run a program, or SQL built from query results."""
    rest = command[1 + len(name) :].strip()
    if name in ("!", "setenv", "gexec"):
        return True
    if name in ("g", "gx", "o", "out", "w", "write") and rest.startswith("|"):
        return True
    return name == "copy" and re.search(r"\bprogram\b", rest, re.I) is not None


def _psql_sql(text: str, target: Target) -> ShellPart:
    result = classify_sql(text)
    expansion = _SHELL_EXPANSION.search(text)
    if result.cls == "unknown" and expansion:
        # The shell completes the SQL: with each $VAR read as a name, the
        # verb still shows (DROP TABLE $t is destructive whatever $t is).
        filled = classify_sql(_SHELL_EXPANSION.sub(_as_identifier, text))
        if filled.cls == "destructive":
            return ShellPart("destructive", target, tuple(effect.text for effect in filled.effects), text, filled)
        shown = expansion.group(0)[:40]
        effect = f"the SQL comes from the shell ({shown}), so AI Guardian can't see it"
        return ShellPart("unseen", target, (effect,), text, result)
    return ShellPart(result.cls, target, tuple(effect.text for effect in result.effects), text, result)


def _as_identifier(match: re.Match[str]) -> str:
    return '"' + match.group(0).replace('"', '""') + '"'


def _worse(current: ShellPart, other: ShellPart) -> ShellPart:
    if SHELL_RANK[other.cls] > SHELL_RANK[current.cls]:
        return ShellPart(other.cls, other.target, current.effects + other.effects, current.sql, current.sql_result)
    return ShellPart(current.cls, current.target, current.effects + other.effects, current.sql, current.sql_result)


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
    ("supabase", ("db", "push"), None, "write", "applies your migrations to the database"),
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


def _tool(program: str, args: list[str], where: _Where) -> ShellPart | None:
    words = [word for word in args if not word.startswith("-")]
    flags = [word for word in args if word.startswith("-")]
    target = _tool_target(program, args, where)
    if program in ("rails", "rake"):
        found = [
            ShellPart(_RAILS_TASKS[task][0], target, (_RAILS_TASKS[task][1],))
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
        return ShellPart(cls, target, (effect.format(name=rest[-1] if rest else "").replace("  ", " "),))
    return None


def _has_flag(flags: list[str], flag: str) -> bool:
    if any(word == flag or word.startswith(flag + "=") for word in flags):
        return True
    if flag == "--clean":  # pg_restore -c, also inside a group such as -cO
        return any(re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", word) for word in flags)
    return False


# ---------------------------------------------------------------------------
# Targets: a database counts only when the command itself names it (ADR-0005).


def _tool_target(program: str, args: list[str], where: _Where) -> Target:
    if where.ctx.remote is not None:
        return _remote_target(where.ctx.remote)
    if program in ("dropdb", "createdb", "pg_restore"):
        hosts = _option_values(args, ("-h", "--host"))
        connections = _option_values(args, ("-d", "--dbname", "--maintenance-db"))
        return _pg_target(hosts, connections, where)
    if program == "supabase":
        return _supabase_target(args)
    url = where.assigns.get("DATABASE_URL")
    if url is not None:  # DATABASE_URL=... prisma ...: the tool reads it from its environment
        found = _connection_host(url)
        if isinstance(found, Target):
            return found
        if not found:
            return Target("unknown", "", "the database in DATABASE_URL")
        if where.container and found.lower() in _LOOPBACK:
            return _container_target(where.container)
        return host_target(found)
    if where.unknown_env:
        return _UNREADABLE_SETTINGS
    if where.container:
        return Target("unknown", "", f"the database the project in container {where.container} is configured to use")
    return Target("unknown", "", "the database your project is configured to use")


_UNREADABLE_SETTINGS = Target(
    "unknown", "", "a database named in settings AI Guardian can't read (an env file or a secrets manager)"
)


def _supabase_target(args: list[str]) -> Target:
    """The Supabase CLI reaches the linked project unless the command says
    --local, or names a database with --db-url."""
    urls = _option_values(args, ("--db-url",))
    if urls:
        found = _connection_host(urls[-1])
        if isinstance(found, Target):
            return found
        return host_target(found) if found else Target("unknown", "", "the database in --db-url")
    refs = [ref for ref in _option_values(args, ("--project-ref",)) if ref and "$" not in ref]
    if refs:
        return supabase_target(refs[-1])
    names = {word.split("=", 1)[0] for word in args if word.startswith("--")}
    if names & {"--linked", "--remote", "--project-ref"}:
        return Target("unknown", "", "the linked Supabase project")
    if "--local" in names:
        return Target("host", "localhost", "the local Supabase database")
    return Target(
        "unknown", "",
        "the linked Supabase project or the local database (the command doesn't say which; --local or --linked does)",
    )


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


def _pg_target(hosts: list[str], connections: list[str], where: _Where) -> Target:
    """The database a psql-style command reaches: a connection string's or
    URL's host (libpq lets it override -h), else the last -h, else PGHOST
    set in the command itself."""
    if where.ctx.remote is not None:
        return _remote_target(where.ctx.remote)
    named: str | None = None
    for value in connections:
        found = _connection_host(value)
        if isinstance(found, Target):
            return found
        named = found or named
    if named is None and hosts:
        named = hosts[-1]  # psql uses the last -h
    if named is None:
        named = where.assigns.get("PGHOST") or None
    if named is not None and ("$" in named or "`" in named):
        return Target("unknown", "", f"the database at {named[:60]}")
    if named is not None and "," in named:
        return Target("unknown", "", f"one of the databases at {named[:60]}")
    hidden = _hidden_settings(where)
    if hidden is not None:
        return hidden
    if where.container and (named is None or named.lower() in _LOOPBACK):
        return _container_target(where.container)
    if named is not None:
        return host_target(named)
    return Target("unknown", "", "the default database (the command doesn't name a host)")


def _hidden_settings(where: _Where) -> Target | None:
    """An unknown target when settings outside the command can redirect it:
    PGSERVICE and PGHOSTADDR override a host, and export or source can set them."""
    names = set(where.assigns)
    if where.container is None:
        names |= {name for name in ("PGHOSTADDR", "PGSERVICE") if where.ctx.env.get(name)}
        if where.ctx.env_changed:
            return Target("unknown", "", "a database AI Guardian can't tell (the command changes connection settings first)")
    if "PGSERVICE" in names:
        return Target("unknown", "", "the database a service file names (PGSERVICE)")
    if "PGHOSTADDR" in names:
        return Target("unknown", "", "the database at the PGHOSTADDR address")
    if where.unknown_env:
        return _UNREADABLE_SETTINGS
    return None


def _remote_target(host: str) -> Target:
    return Target("unknown", "", f"a database reached through ssh {host}")


def _container_target(container: str) -> Target:
    return Target("host", f"docker:{container}", f"the database in container {container}")


_CONNINFO = re.compile(r"(\w+)\s*=\s*(?:'((?:[^'\\]|\\.)*)'|(\S+))")


def _connection_host(value: str) -> str | Target | None:
    """The host a postgres:// URL or "key=value" connection string names;
    None when it names none (a plain database name); an unknown target when
    the database can't be told from the text."""
    if "$" in value or "`" in value:
        return Target("unknown", "", f"the database in {value[:60]}")
    if value.lower().startswith(("postgres://", "postgresql://")):
        try:
            split = urlsplit(value)
            host = split.hostname
        except ValueError:
            return Target("unknown", "", "a database whose address AI Guardian can't read")
        settings = {key.lower() for key in parse_qs(split.query, keep_blank_values=True)}
        if settings & {"host", "hostaddr", "service"}:
            return Target("unknown", "", "the database the address's host, hostaddr or service setting picks")
        if "," in split.netloc.rsplit("@", 1)[-1]:
            return Target("unknown", "", "one of several databases in the address")
        return host or None
    if "=" in value:
        settings = {key.lower(): quoted or plain for key, quoted, plain in _CONNINFO.findall(value)}
        if "service" in settings or "hostaddr" in settings:
            return Target("unknown", "", "the database a service or hostaddr setting picks")
        host = settings.get("host") or None
        if host is not None and "," in host:
            return Target("unknown", "", f"one of the databases at {host[:60]}")
        return host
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
