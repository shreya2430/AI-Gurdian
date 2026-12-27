"""Claude Code PreToolUse hook entry point, started by hooks/guard.

Reads the hook JSON on stdin and prints a decision (or nothing). It never
raises: an internal error on a call that reached it asks, never allows.
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence, TextIO

from .config import Config, guardian_home, load_config
from .decide import Decision, decide, render
from .log import log_decision
from .shell import inspect_command
from .sql import RANK, SqlResult, classify_sql
from .targets import UNKNOWN_TARGET
from .tools import inspect_tool_call

NO_OPINION = Decision("none", "", None)
EDIT_TOOLS = ("Edit", "Write", "MultiEdit")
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

    if tool == "Bash":
        command = arguments.get("command")
        if not isinstance(command, str):
            return NO_OPINION, facts
        call = inspect_command(command, home)
        if call is None:
            return NO_OPINION, facts
        facts.update(source="shell", target=call.target.key())
        result = call.sql_result
        if result is not None:
            facts.update(fingerprint=result.fingerprint, kinds=list(result.kinds))
        sql_decided = result is not None and result.cls == call.cls
        effects = effects_for(result, call.cls) if sql_decided else list(call.effects)
        facts["effects"] = effects
        decision = decide(
            call.cls,
            call.target,
            cfg,
            effects=effects,
            sql=call.sql if sql_decided else None,
            source="shell",
            command=command,
        )
        return decision, facts

    if tool in EDIT_TOOLS:
        path = arguments.get("file_path")
        cwd = payload.get("cwd")
        if not isinstance(path, str) or not _inside_home(path, home, cwd if isinstance(cwd, str) else None):
            return NO_OPINION, facts
        facts.update(source="edit", target="self", effects=["edits a file in AI Guardian's folder"])
        decision = decide(
            "self", UNKNOWN_TARGET, cfg,
            effects=("edits a file in AI Guardian's folder",), sql=None, source="edit", command=path,
        )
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
        return decision, facts

    return NO_OPINION, facts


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
