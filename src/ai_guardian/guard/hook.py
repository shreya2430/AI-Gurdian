"""Claude Code PreToolUse hook entry point, started by hooks/guard.

Reads the hook JSON on stdin and prints a decision (or nothing). It never
raises: an internal error on a call that reached it asks, never allows.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit
from pathlib import Path
from typing import Any, Mapping, Sequence, TextIO

from .config import Config, guardian_home, load_config
from .decide import Decision, decide, excerpt, render
from .log import log_decision
from .shell import LOOSENING, SETTINGS_EFFECT, SHELL_RANK, ShellCall, ShellPart, inspect_command
from .sql import RANK, SqlResult, classify_sql
from .targets import UNKNOWN_TARGET
from .tools import inspect_tool_call

NO_OPINION = Decision("none", "", None)
EDIT_TOOLS = ("Edit", "Write", "MultiEdit")
# Monitor runs its command in the same shell as Bash.
SHELL_TOOLS = ("Bash", "Monitor")
INTERNAL_ERROR = (
    "AI Guardian hit an internal error and couldn't check this call. Approve only if you're sure"
    " it's safe. Run /ai-guardian:check to see what's wrong."
)


def handle(payload: Mapping[str, object], cfg: Config, home: Path) -> Decision:
    """Decide one PreToolUse call."""
    return _handle(payload, cfg, home)[0]


def evaluate(payload: Mapping[str, object], cfg: Config, home: Path) -> tuple[Decision, dict[str, Any]]:
    """Decide one call and say why: the decision, plus facts such as the
    target key, effects, fingerprint and statement kinds (used by "guardian explain")."""
    return _handle(payload, cfg, home)


def main(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> int:
    started = time.perf_counter()
    try:
        payload = json.loads(_read(stdin))
    except Exception:  # noqa: BLE001 - not JSON: no opinion
        return 0
    if not isinstance(payload, dict):
        return 0

    home = guardian_home()
    cfg: Config | None = None
    try:
        cfg = load_config(home)
        decision, facts = _handle(payload, cfg, home)
    except Exception as exc:  # noqa: BLE001
        if not isinstance(payload.get("tool_name"), str):
            return 0
        decision = Decision("ask", INTERNAL_ERROR, "unknown")
        facts = {"tool": payload.get("tool_name"), "error": type(exc).__name__}

    output = render(decision)
    if not output:
        return 0
    try:
        stdout.write(output + "\n")
        stdout.flush()
    except Exception:  # noqa: BLE001
        pass
    log_decision(_record(payload, decision, facts, cfg, started), home)
    return 0


# ---------------------------------------------------------------------------


def _handle(payload: Mapping[str, object], cfg: Config, home: Path) -> tuple[Decision, dict[str, Any]]:
    tool = payload.get("tool_name")
    tool_input = payload.get("tool_input")
    arguments = tool_input if isinstance(tool_input, dict) else {}
    facts: dict[str, Any] = {"tool": tool if isinstance(tool, str) else None}

    if tool in SHELL_TOOLS:
        command = arguments.get("command")
        if not isinstance(command, str):
            return NO_OPINION, facts
        cwd = payload.get("cwd")
        call = inspect_command(command, home, cfg=cfg, cwd=cwd if isinstance(cwd, str) else None)
        if call is None:
            return NO_OPINION, facts
        decision, part, effects = _decide_shell(call, cfg, command)
        if cfg.undo_enabled and part.sql_result is not None and part.sql_result.cls == "destructive" and decision.action in {"ask", "allow"}:
            decision = _backup_postgres(decision, command, part.sql or "", str(cwd or os.getcwd()), home, cfg)
        if part.action is not None and part.action.undoable and decision.action in {"ask", "allow"} and cfg.undo_enabled:
            try:
                from ai_guardian.undo.store import create_backup

                info = part.action
                backup = None
                paths = list(info.paths)
                if info.kind == "git" and info.git_op == "clean":
                    paths = _git_clean_paths(info.repo or str(cwd or os.getcwd()), command)
                if info.kind == "files" and paths:
                    backup = create_backup(home, kind="files", summary=effects[0] if effects else "selected files",
                                           command=command, cwd=str(cwd or os.getcwd()), data={"paths": paths},
                                           max_backup_mb=cfg.undo_max_backup_mb, keep_days=cfg.undo_keep_days,
                                           max_total_mb=cfg.undo_max_total_mb)
                elif info.kind == "git" and info.git_op in {
                    "reset-hard", "checkout-paths", "restore", "branch-delete", "stash-drop", "push-force"
                }:
                    repo = info.repo or str(cwd or os.getcwd())
                    words = shlex.split(command)
                    data = {"git_op": info.git_op, "paths": list(info.paths)}
                    refs = []
                    if info.git_op in {"reset-hard", "checkout-paths", "restore"}:
                        head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True,
                                              text=True, timeout=1, check=True).stdout.strip()
                        branch = subprocess.run(["git", "-C", repo, "branch", "--show-current"], capture_output=True,
                                                text=True, timeout=1, check=True).stdout.strip()
                        stash = subprocess.run(["git", "-C", repo, "stash", "create", "AI Guardian undo"],
                                               capture_output=True, text=True, timeout=2, check=True).stdout.strip()
                        data.update(head=head, branch=branch, stash=stash,
                                    restore_instruction=f"Restore saved Git state at {head}")
                        refs = [head] + ([stash] if stash else [])
                    elif info.git_op == "branch-delete":
                        branch = words[-1]
                        head = subprocess.run(["git", "-C", repo, "rev-parse", f"refs/heads/{branch}"],
                                              capture_output=True, text=True, timeout=1, check=True).stdout.strip()
                        data.update(branch=branch, head=head, restore_instruction=f"Recreate branch {branch} at {head}")
                        refs = [head]
                    elif info.git_op == "stash-drop":
                        selector = next((w for w in reversed(words) if w.startswith("stash@{")), "stash@{0}")
                        if "clear" in words:
                            shas = subprocess.run(["git", "-C", repo, "stash", "list", "--format=%H"],
                                                  capture_output=True, text=True, timeout=1, check=True).stdout.splitlines()
                        else:
                            shas = [subprocess.run(["git", "-C", repo, "rev-parse", selector], capture_output=True,
                                                   text=True, timeout=1, check=True).stdout.strip()]
                        data.update(stash_shas=shas, restore_instruction=f"Restore {len(shas)} saved Git stash item(s)")
                        refs = shas
                    else:
                        remote, branch, head = _force_push_restore(repo, words)
                        command_line = (f"git push --force-with-lease=refs/heads/{branch}:{head} "
                                        f"{remote} HEAD:refs/heads/{branch}")
                        data.update(remote=remote, remote_branch=branch, old_sha=head, manual_only=True,
                                    restore_command=command_line,
                                    restore_instruction=f"After restoring, run this to restore remote branch {branch}")
                        refs = [head]
                    backup = create_backup(home, kind="git", summary=effects[0] if effects else "Git changes",
                                           command=command, cwd=repo, data=data,
                                           max_backup_mb=cfg.undo_max_backup_mb, keep_days=cfg.undo_keep_days,
                                           max_total_mb=cfg.undo_max_total_mb)
                    for index, sha in enumerate(refs):
                        subprocess.run(["git", "-C", repo, "update-ref", f"refs/ai-guardian/{backup['id']}/{index}", sha],
                                       timeout=1, check=True)
                else:
                    decision = Decision(decision.action, decision.reason + "\nNo backup: this action is not supported yet.", decision.cls)
            except TimeoutError:
                decision = Decision(decision.action, decision.reason + "\nNo backup: it took too long.", decision.cls)
            except ValueError:
                decision = Decision(decision.action, decision.reason + "\nNo backup: it exceeds the configured size limit.", decision.cls)
            except Exception:  # noqa: BLE001 - backup failure must never allow a destructive action silently
                decision = Decision(decision.action, decision.reason + "\nNo backup: AI Guardian couldn't save it.", decision.cls)
            else:
                if info.kind == "files" and paths or info.kind == "git" and info.git_op in {
                    "reset-hard", "checkout-paths", "restore", "branch-delete", "stash-drop", "push-force"
                }:
                    if backup:
                        decision = _with_backup(decision, backup["id"])
        facts.update(source="shell", target=part.target.key(), effects=effects)
        if part.sql_result is not None:
            facts.update(fingerprint=part.sql_result.fingerprint, kinds=list(part.sql_result.kinds))
        return decision, facts

    if tool in EDIT_TOOLS:
        path = arguments.get("file_path")
        cwd = payload.get("cwd")
        if not isinstance(path, str):
            return NO_OPINION, facts
        if _inside_home(path, home, cwd if isinstance(cwd, str) else None):
            effect = "edits a file in AI Guardian's folder"
        elif _claude_settings(path, cwd if isinstance(cwd, str) else None) and (
            _loosens(arguments) or _names_guardian_now(path, cwd if isinstance(cwd, str) else None)
        ):
            effect = SETTINGS_EFFECT
        else:
            return NO_OPINION, facts
        facts.update(source="edit", target="self", effects=[effect])
        decision = decide("self", UNKNOWN_TARGET, cfg, effects=(effect,), sql=None, source="edit", command=path)
        return decision, facts

    if isinstance(tool, str) and tool.startswith("mcp__"):
        call = inspect_tool_call(tool, tool_input, cfg)
        if call is None:
            return NO_OPINION, facts
        facts.update(source="mcp", target=call.target.key())
        if call.kind == "unusable":
            facts["effects"] = ["the tool's SQL argument is missing or isn't text"]
            decision = decide(
                "unknown", call.target, cfg,
                effects=("the tool's SQL argument is missing or isn't text",), sql=None, source="mcp",
            )
        elif call.kind == "write_tool":
            shown = f"{tool.rsplit('__', 1)[-1]} {_compact(tool_input)}"
            facts["effects"] = [call.effect or ""]
            decision = decide(
                "unseen", call.target, cfg,
                effects=(call.effect or "",), sql=None, source="mcp", command=shown,
            )
        elif call.kind == "destructive_tool":
            shown = f"{tool.rsplit('__', 1)[-1]} {_compact(tool_input)}"
            facts["effects"] = [call.effect or ""]
            decision = decide(
                "destructive", call.target, cfg,
                effects=(call.effect or "",), sql=None, source="mcp", command=shown,
            )
        else:
            result = _classify_many(call.sql)
            facts.update(
                fingerprint=result.fingerprint, kinds=list(result.kinds), effects=effects_for(result, result.cls)
            )
            decision = decide(
                result.cls, call.target, cfg,
                effects=facts["effects"], sql=";\n".join(call.sql), source="mcp",
            )
            if result.cls == "destructive" and cfg.undo_enabled:
                decision = Decision(decision.action, decision.reason + "\nNo backup: AI Guardian can't reach this database to back it up.", decision.cls)
        return decision, facts

    return NO_OPINION, facts


def _with_backup(decision: Decision, backup_id: str) -> Decision:
    reason = decision.reason.replace(" This can't be undone.", "").replace("This can't be undone.", "")
    return Decision(decision.action, reason + f"\nBackup saved: undo with `guardian undo {backup_id}`.", decision.cls)


def _git_clean_paths(repo: str, command: str) -> list[str]:
    """Ask Git for the exact dry-run removal list; never run the destructive command."""
    try:
        words = shlex.split(command)
        clean = next(i for i, word in enumerate(words) if word == "clean")
        flags = words[clean + 1:]
        result = subprocess.run(["git", "-C", repo, "clean", "-n", *flags], capture_output=True,
                                text=True, timeout=2, check=False)
        removed = []
        for line in result.stdout.splitlines():
            match = re.match(r"Would remove (.*)$", line.strip())
            if match:
                removed.append(str(Path(repo) / match.group(1)))
        return removed
    except (ValueError, OSError, subprocess.SubprocessError):
        return []


def _force_push_restore(repo: str, words: list[str]) -> tuple[str, str, str]:
    push = words.index("push")
    positional = [word for word in words[push + 1:] if not word.startswith("-")]
    if len(positional) < 2:
        raise ValueError("remote branch isn't explicit")
    remote, refspec = positional[0], positional[-1]
    branch = refspec.split(":")[-1].lstrip("+")
    if branch.startswith("refs/heads/"):
        branch = branch.removeprefix("refs/heads/")
    head = subprocess.run(["git", "-C", repo, "rev-parse", f"refs/remotes/{remote}/{branch}"],
                          capture_output=True, text=True, timeout=1, check=True).stdout.strip()
    return remote, branch, head


def _affected_tables(sql: str) -> list[str]:
    """Extract table names from common destructive statements conservatively."""
    identifier = r'(?:"[^"]+"|[A-Za-z_][\w$]*)(?:\.(?:"[^"]+"|[A-Za-z_][\w$]*))?'
    tables: list[str] = []
    for statement in sql.split(";"):
        drop = re.search(r"(?is)\bDROP\s+TABLE\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?(.+)", statement)
        truncate = re.search(r"(?is)\bTRUNCATE\s+(?:TABLE\s+)?(.+)", statement)
        if drop or truncate:
            tail = (drop or truncate).group(1)
            tail = re.split(r"(?i)\s+(?:CASCADE|RESTRICT|RESTART|CONTINUE)\b", tail, maxsplit=1)[0]
            tables.extend(re.findall(identifier, tail))
            continue
        match = re.search(r"(?is)\b(?:DELETE\s+FROM|UPDATE|INSERT\s+INTO)\s+(" + identifier + r")", statement)
        if match:
            tables.append(match.group(1))
    return list(dict.fromkeys(tables))


def _backup_postgres(decision: Decision, command: str, sql: str, cwd: str, home: Path, cfg: Config) -> Decision:
    """Dump affected tables using only connection details written in the command."""
    from ai_guardian.undo.store import create_backup, prune

    try:
        words = shlex.split(command)
        if [Path(word).name for word in words].count("psql") != 1:
            raise ValueError("not exactly one psql command")
        urls = [word for word in words if word.startswith(("postgres://", "postgresql://"))]
        options: list[str] = []
        explicit: dict[str, str] = {}
        index = 0
        while index < len(words):
            word = words[index]
            if word in _PSQL_FLAGS and index + 1 < len(words):
                flag = _PSQL_FLAGS[word]
                if flag in explicit:
                    raise ValueError("connection given twice")
                explicit[flag] = words[index + 1]
                options.extend((flag, words[index + 1]))
                index += 2
                continue
            index += 1
        if len(urls) > 1 or (urls and explicit):
            raise ValueError("connection given twice")
        url = urls[0] if urls else None
        if url:
            parts = urlsplit(url)
            if parts.query or not _local_host(parts.hostname or ""):
                raise ValueError("not a local database")
            # Saved without its password: restoring uses PGPASSWORD or ~/.pgpass.
            netloc = (parts.username or "") + ("@" if parts.username else "") + (parts.hostname or "")
            netloc += f":{parts.port}" if parts.port else ""
            safe_url = urlunsplit((parts.scheme, netloc, parts.path, "", ""))
        else:
            if "-d" not in explicit or not _local_host(explicit.get("-h", "localhost")):
                raise ValueError("not a local database")
            safe_url = None
        tables = _affected_tables(sql)
        if not tables or re.search(r"(?i)\b(?:database|schema)\b", sql):
            raise ValueError("affected tables aren't safely identifiable")
        # Only the password the command itself sets: never service files or other PG* settings.
        env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        for word in words:
            if word.startswith("PGPASSWORD="):
                env["PGPASSWORD"] = word.split("=", 1)[1]
        args = ["pg_dump", "--format=custom"]
        if url:
            args.append(url)
        else:
            args.extend(options)
        for table in tables:
            args.extend(("-t", table))
        args.append("-w")
        entry = create_backup(home, kind="postgres", summary="Postgres tables " + ", ".join(tables),
                              command=command, cwd=cwd, data={"tables": tables},
                              max_backup_mb=cfg.undo_max_backup_mb, keep_days=cfg.undo_keep_days,
                              max_total_mb=cfg.undo_max_total_mb, timeout=cfg.undo_timeout_seconds)
        destination = home / "backups" / entry["id"] / "database.dump"
        with destination.open("wb") as output:
            subprocess.run(args, cwd=cwd, env=env, stdout=output, stderr=subprocess.PIPE,
                           timeout=cfg.undo_timeout_seconds, check=True)
        os.chmod(destination, 0o600)
        entry["size_bytes"] = destination.stat().st_size
        restore_args = ["pg_restore", "--clean", "--if-exists", "--single-transaction", "-w"]
        if url:
            restore_args.extend(("-d", safe_url))
        else:
            restore_args.extend(options)
        restore_args.append(str(destination))
        entry["restore_args"] = restore_args
        if destination.stat().st_size > cfg.undo_max_backup_mb * 1024 * 1024:
            shutil.rmtree(home / "backups" / entry["id"], ignore_errors=True)
            return Decision(decision.action, decision.reason + "\nNo backup: it exceeds the configured size limit.", decision.cls)
        (home / "backups" / entry["id"] / "manifest.json").write_text(json.dumps(entry, indent=2) + "\n")
        os.chmod(home / "backups" / entry["id"] / "manifest.json", 0o600)
        return Decision(decision.action, decision.reason + f"\nBackup of table(s) {', '.join(tables)} saved: "
                        f"`guardian undo {entry['id']}` brings them back as they are now.", decision.cls)
    except subprocess.TimeoutExpired:
        try:
            shutil.rmtree(home / "backups" / entry["id"], ignore_errors=True)
        except (UnboundLocalError, OSError):
            pass
        return Decision(decision.action, decision.reason + "\nNo backup: it took too long.", decision.cls)
    except Exception:
        try:
            shutil.rmtree(home / "backups" / entry["id"], ignore_errors=True)
        except (UnboundLocalError, OSError):
            pass
        return Decision(decision.action, decision.reason + "\nNo backup: AI Guardian only backs up a local database "
                        "named in the command, before you approve.", decision.cls)


_PSQL_FLAGS = {"-h": "-h", "--host": "-h", "-p": "-p", "--port": "-p", "-U": "-U", "--username": "-U",
               "-d": "-d", "--dbname": "-d"}


def _local_host(host: str) -> bool:
    return host in ("localhost", "127.0.0.1", "::1", "") or host.startswith("/")


def _decide_shell(call: ShellCall, cfg: Config, command: str) -> tuple[Decision, ShellPart, list[str]]:
    """Decide each part of a command against its own database, then combine
    (ADR-0004): deny over ask over no opinion over allow. A part AI Guardian
    didn't read stops an allow, so an allow never covers what it didn't see."""
    decided: list[tuple[Decision, ShellPart, list[str], str | None]] = []
    for part in call.parts:
        result = part.sql_result
        sql_decided = result is not None and result.cls == part.cls
        effects = effects_for(result, part.cls) if sql_decided else list(part.effects)
        sql = part.sql if sql_decided else None
        decision = decide(part.cls, part.target, cfg, effects=effects, sql=sql, source="shell", command=command)
        decided.append((decision, part, effects, sql))
    for action in ("deny", "ask"):
        chosen = [item for item in decided if item[0].action == action]
        if chosen:
            primary = max(chosen, key=lambda item: SHELL_RANK[item[1].cls])
            others = [item for item in decided if item[0].action in ("deny", "ask") and item is not primary]
            reason = primary[0].reason + "".join(_also(item[0], item[3]) for item in others)
            return Decision(action, reason, primary[0].cls), primary[1], primary[2]
    primary = max(decided, key=lambda item: SHELL_RANK[item[1].cls])
    if call.unread:
        return NO_OPINION, primary[1], primary[2]
    return primary[0], primary[1], primary[2]


_PREFIX = re.compile(r"^⚠ ?AI Guardian(?: \(strict mode\))?: |^AI Guardian: ")


def _also(decision: Decision, sql: str | None) -> str:
    """Another part of the same command that also needs approval: every database and risky statement is shown."""
    head = _PREFIX.sub("", decision.reason.split("\n", 1)[0])
    text = f"\nAlso in this command: {head}"
    if sql:
        text += "\n  " + excerpt(sql)
    return text


def _claude_settings(path: str, cwd: str | None = None) -> bool:
    """Claude Code's settings files, where a plugin or every hook can be turned off:
    settings.json and settings.local.json in a folder whose name mentions Claude
    (.claude, or a config folder such as ~/.claude-work) or in CLAUDE_CONFIG_DIR,
    and managed-settings.json."""
    name = Path(path.replace("\\", "/")).name.lower()
    if name == "managed-settings.json":
        return True
    if name not in ("settings.json", "settings.local.json"):
        return False
    try:
        written = _absolute(path, cwd)
        folders = {written.parent, written.resolve().parent}
        config_dir = os.environ.get("CLAUDE_CONFIG_DIR")
        if config_dir and Path(config_dir).expanduser().resolve() in {folder.resolve() for folder in folders}:
            return True
    except (OSError, RuntimeError, ValueError):
        return True  # can't tell where it is: treat it as a settings file
    return any("claude" in folder.name.lower() for folder in folders)


def _names_guardian_now(path: str, cwd: str | None) -> bool:
    """Whether the settings file, as it is now, mentions AI Guardian or the settings
    that turn it off. A Write replaces the whole file, and an Edit can flip a value
    without naming its key, so either can drop AI Guardian's entry."""
    try:
        with _absolute(path, cwd).open("rb") as handle:
            text = handle.read(1_000_001)
    except FileNotFoundError:
        return False
    except (OSError, RuntimeError, ValueError):
        return True  # can't read it: ask
    if len(text) > 1_000_000:
        return True
    return bool(LOOSENING.search(text.decode("utf-8", "replace")))


def _absolute(path: str, cwd: str | None) -> Path:
    candidate = Path(os.path.expanduser(path))
    if not candidate.is_absolute():
        candidate = Path(cwd or os.getcwd()) / candidate
    return candidate


def _loosens(arguments: Mapping[str, object]) -> bool:
    texts: list[object] = [arguments.get(key) for key in ("content", "old_string", "new_string")]
    edits = arguments.get("edits")
    if isinstance(edits, list):
        for edit in edits:
            if isinstance(edit, dict):
                texts += [edit.get("old_string"), edit.get("new_string")]
    return any(isinstance(text, str) and LOOSENING.search(text) for text in texts)


def _classify_many(statements: Sequence[str]) -> SqlResult:
    """Classify each SQL text on its own and combine: the worst class wins."""
    results = [classify_sql(sql) for sql in statements]
    if len(results) == 1:
        return results[0]
    worst = max(results, key=lambda result: RANK[result.cls])
    effects = tuple(
        sorted({effect: None for result in results for effect in result.effects}, key=lambda e: -RANK[e.severity])
    )
    fingerprints = [result.fingerprint for result in results if result.fingerprint]
    return SqlResult(
        worst.cls,
        effects,
        tuple(kind for result in results for kind in result.kinds),
        ",".join(fingerprints) or None,
        next((result.error for result in results if result.error), None),
    )


def effects_for(result: SqlResult | None, cls: str) -> list[str]:
    """The effects that explain this class: a DROP's message shouldn't list its COMMIT."""
    if result is None:
        return []
    if cls == "unknown":
        return [result.error or "it couldn't be read"]
    return [effect.text for effect in result.effects if effect.severity == cls]


def _inside_home(path: str, home: Path, cwd: str | None) -> bool:
    if ".ai-guardian" in Path(path).parts:
        return True  # any AI Guardian folder, also one seen through another path (a container, a mount)
    try:
        candidate = Path(os.path.expanduser(path))
        if not candidate.is_absolute():
            candidate = Path(cwd or os.getcwd()) / candidate
        candidate = candidate.resolve()
        homes = {home.expanduser().resolve(), (Path.home() / ".ai-guardian").resolve()}
    except (OSError, RuntimeError, ValueError):
        return ".ai-guardian" in path
    return any(candidate == folder or folder in candidate.parents for folder in homes)


def _compact(value: object) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, separators=(", ", "="))
    except (TypeError, ValueError):
        text = str(value)
    return text[:200]


def _read(stdin: TextIO) -> str:
    buffer = getattr(stdin, "buffer", None)
    if buffer is not None:
        return buffer.read().decode("utf-8", errors="replace")
    return stdin.read()


def _record(
    payload: Mapping[str, object],
    decision: Decision,
    facts: Mapping[str, Any],
    cfg: Config | None,
    started: float,
) -> dict[str, Any]:
    """What goes in the log: never SQL text, commands, connection strings or passwords."""
    target = facts.get("target")
    if isinstance(target, str) and "@" in target:
        kind, _, rest = target.partition(":")
        target = f"{kind}:{rest.rsplit('@', 1)[-1]}"
    return {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "session": payload.get("session_id") if isinstance(payload.get("session_id"), str) else None,
        "mode": payload.get("permission_mode") if isinstance(payload.get("permission_mode"), str) else None,
        "tool": facts.get("tool"),
        "source": facts.get("source"),
        "target": target[:120] if isinstance(target, str) else None,
        "cls": decision.cls,
        "action": decision.action,
        "fingerprint": facts.get("fingerprint"),
        "kinds": facts.get("kinds"),
        "config_error": bool(cfg and cfg.error),
        "error": facts.get("error"),
        "ms": round((time.perf_counter() - started) * 1000, 1),
    }


if __name__ == "__main__":
    raise SystemExit(main())
