"""Turn a class and a database into allow / ask / deny, with the message
(spec 4.4 and 4.5, ADR-0010).

| class                 | development database | other database                        |
|-----------------------|----------------------|---------------------------------------|
| read                  | allow                | allow                                 |
| write, unseen         | allow                | ask                                   |
| unknown               | ask                  | ask                                   |
| destructive           | ask                  | ask with a warning; deny when strict  |
| self                  | ask                  | ask                                   |

The hook asks in every permission mode; Claude Code refuses an ask that
nobody can answer. Only strict mode denies.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Literal, Sequence

from .config import Config, is_development
from .targets import Target

Action = Literal["allow", "ask", "deny", "none"]
EXCERPT_CHARS = 300
SHORTENED = "… (shortened)"
MAX_EFFECT_LINES = 4


@dataclass(frozen=True)
class Decision:
    action: Action
    reason: str
    cls: str | None = None


def decide(
    cls: str,
    target: Target,
    cfg: Config,
    *,
    effects: Sequence[str],
    sql: str | None,
    source: str,
    command: str | None = None,
) -> Decision:
    """cls: read|write|destructive|unknown|unseen|self. source: mcp|shell|edit.
    command: the shell command or file path, shown when there is no SQL."""
    development = is_development(target, cfg)
    shown = sql if sql is not None else command
    note = _config_note(cfg)

    if cls == "read":
        return Decision("allow", f"AI Guardian: read-only SQL on {target.label}.{note}", cls)

    if cls in ("write", "unseen"):
        summary = _summary(effects) or "makes changes"
        if development:
            return Decision("allow", f"AI Guardian: allowed on development database {target.label} — {summary}.", cls)
        if cls == "write":
            head = f"AI Guardian: changes data on {target.label} — {summary}."
        else:
            head = f"AI Guardian: can't see all the SQL this runs on {target.label} — {summary}."
        return Decision("ask", _lines(head, shown, [], note), cls)

    if cls == "unknown":
        head = f"AI Guardian: can't check this SQL on {target.label} — {_summary(effects) or 'it could not be read'}."
        tail = ["Approve only if you know what it does."]
        return Decision("ask", _lines(head, shown, tail, note), cls)

    if cls == "destructive":
        what = "SQL" if sql is not None else ("action" if source == "mcp" else "command")
        mark = "(marked as development)" if development else "(not marked as development)"
        effect_lines = _effect_lines(effects)
        if cfg.strict and not development:
            head = f"⚠ AI Guardian (strict mode): blocked DESTRUCTIVE {what} on {target.label} {mark}"
            tail = effect_lines + [
                "Strict mode blocks this. Stop and tell the user what you wanted to run and why;"
                " they can run it themselves if they want it."
            ]
            return Decision("deny", _lines(head, shown, tail, note), cls)
        head = f"⚠ AI Guardian: DESTRUCTIVE {what} on {target.label} {mark}"
        return Decision("ask", _lines(head, shown, effect_lines, note, note_first=True), cls)

    if cls == "self":
        head = f"AI Guardian: this changes AI Guardian itself — {_summary(effects) or 'its settings or files'}."
        tail = ["AI Guardian asks every time, so an agent can't loosen it without you."]
        return Decision("ask", _lines(head, shown, tail, note), cls)

    return Decision("none", "", None)


def render(decision: Decision) -> str:
    """The hook's stdout: "" for no opinion, else Claude Code's decision JSON."""
    if decision.action == "none":
        return ""
    return json.dumps(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": decision.action,
                "permissionDecisionReason": decision.reason,
            }
        }
    )


def excerpt(text: str, limit: int = EXCERPT_CHARS) -> str:
    flat = re.sub(r"\s+", " ", text).strip()
    return flat if len(flat) <= limit else flat[:limit].rstrip() + SHORTENED


def _summary(effects: Sequence[str]) -> str:
    unique = list(dict.fromkeys(effect for effect in effects if effect))
    if len(unique) > 3:
        return "; ".join(unique[:3]) + f"; and {len(unique) - 3} more"
    return "; ".join(unique)


def _effect_lines(effects: Sequence[str]) -> list[str]:
    unique = list(dict.fromkeys(effect for effect in effects if effect))
    shown = []
    for effect in unique[:MAX_EFFECT_LINES]:
        text = effect.rstrip(".")
        shown.append(text[:1].upper() + text[1:] + ".")
    if len(unique) > MAX_EFFECT_LINES:
        shown.append(f"And {len(unique) - MAX_EFFECT_LINES} more.")
    if not shown:
        shown = ["It can delete data."]
    if not any("This can't be undone." in line for line in shown):
        shown[-1] += " This can't be undone."
    return shown


def _config_note(cfg: Config) -> str:
    if not cfg.error:
        return ""
    return (
        f"\nNote: {cfg.error[:200]}. AI Guardian is using safe defaults"
        " (strict mode off, nothing marked as development) until it's fixed."
    )


def _lines(head: str, shown: str | None, tail: list[str], note: str, note_first: bool = False) -> str:
    lines = [head]
    if note and note_first:
        lines.append(note.strip())
    if shown:
        lines.append("  " + excerpt(shown))
    lines.extend("  " + line for line in tail)
    text = "\n".join(lines)
    if note and not note_first:
        text += note
    return text
