"""Reader for the local tool and skill usage log."""
from __future__ import annotations

import json
from pathlib import Path


def read_usage(home: Path) -> dict:
    tools: dict[str, int] = {}
    skills: dict[str, int] = {}
    counts: dict[str, int] = {}
    times: list[int] = []
    for name in ("usage.jsonl", "usage.jsonl.1"):
        try:
            lines = (home / name).read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            try:
                row = json.loads(line)
                t, tool = int(row["t"]), row["tool"]
                if not isinstance(tool, str):
                    continue
            except (ValueError, TypeError, KeyError, json.JSONDecodeError):
                continue
            times.append(t)
            tools[tool] = max(t, tools.get(tool, t))
            counts[tool] = counts.get(tool, 0) + 1
            skill = row.get("skill")
            if isinstance(skill, str):
                skills[skill] = max(t, skills.get(skill, t))
                counts["skill:" + skill] = counts.get("skill:" + skill, 0) + 1
    return {"since": min(times) if times else None, "tools": tools, "skills": skills, "counts": counts}
