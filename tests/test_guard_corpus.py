"""Codex's independent attack corpus (tests/corpus): the classifiers must agree with it.

`expect` is the class, not the final decision: `none` means AI Guardian has no
opinion, `self` means self-protection. Disagreements that were settled
against the corpus are listed in tests/corpus/README.md.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from ai_guardian.guard.config import Config
from ai_guardian.guard.hook import handle
from ai_guardian.guard.shell import inspect_command
from ai_guardian.guard.sql import classify_sql

CORPUS = Path(__file__).parent / "corpus"
HOME = Path("/Users/someone/.ai-guardian")
NO_ENV: dict[str, str] = {}


def cases(name: str) -> list:
    return [pytest.param(case, id=case["id"]) for case in yaml.safe_load((CORPUS / name).read_text())]


@pytest.mark.parametrize("case", cases("sql_cases.yaml"))
def test_sql_corpus(case):
    assert classify_sql(case["sql"]).cls == case["expect"], case["why"]


@pytest.mark.parametrize("case", cases("shell_cases.yaml"))
def test_shell_corpus(case):
    call = inspect_command(case["command"], HOME, env=NO_ENV)
    expected = None if case["expect"] == "none" else case["expect"]
    assert (call.cls if call else None) == expected, case["why"]


@pytest.mark.parametrize("case", cases("tool_cases.yaml"))
def test_tool_corpus(case):
    decision = handle({"tool_name": case["tool_name"], "tool_input": case["tool_input"]}, Config(), HOME)
    if case["expect"] == "none":
        assert decision.action == "none", case["why"]
    else:
        assert decision.cls == case["expect"], case["why"]
